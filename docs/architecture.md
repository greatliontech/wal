# Architecture and Design Decisions

`wal` is a shared, multi-stream, segment-based write-ahead log in pure Go. Formal behavioral requirements, persisted byte layouts, crash semantics, and concurrency contracts live in [`docs/specs/wal.md`](specs/wal.md). This document explains the primary architectural decisions behind `wal`, the workloads they serve, and why common alternatives were rejected.

## Package Structure

`wal` is intentionally structured as a single leaf package (`github.com/greatliontech/wal`) with narrow internal file boundaries:

- **`wal.go` & `doc.go`**: Public types (`Entry`, `Cell`, `Class`, `Summary`, `Stats`), configuration limits (`DefaultSegmentSize`, `MinSegmentSize`), and immutable `const` error sentinels.
- **`store.go`**: Top-level `Store` coordination, `Open` and read-only `Inspect`, per-stream write-serialization trap (`streamOps`), and cross-stream pin-refresh exclusion (`refreshMu`).
- **`metrics.go`**: Point-in-time `Metrics` and lightweight in-flight `FlushSignal` observability snapshots (`Store.Metrics`, `Store.FlushSignal`).
- **`segment.go`, `replay.go`, `flush.go`, & `reclaim.go`**: Preallocated segment lifecycle, scatter-gather oversized writes, background spare pre-warming, and bounded LRU read-handle pins (`segment.go`); 80-byte Format v2 segment headers, CSPRNG+epoch-rooted XXH3-64 chain verification, parallel sealed-segment scan, and crash replay with adoption marks (`replay.go`); wave and pipelined flush engines, async completion heap, and adaptive batching windows (`flush.go`); and prefix space reclamation, deferred pinned cleanup, bounded recycle pool, and blocker queries (`reclaim.go`).
- **`record.go`**: Little-endian binary codec for the six record kinds (`append`, `floor`, `tombstone`, `seal`, `install`, `adopt`) and fast header-only `peekAppend` stream filtering.
- **`index.go`, `cache.go`, & `cells.go`**: Write-time rewind fold over sparse-sampled `provRange` spans, cold segment reader with generation-fenced read pins, single-pass `ScanLive` recovery walker, byte-bounded per-stream FIFO ring tail cache with an `O(log active)` global eviction min-heap, and per-stream `Cell` registers.
- **`scrub.go`**: Online integrity verification across sealed segments and the active segment's written prefix, paired with flush-watermark dead-segment discrimination.
- **`xaes.go`**: Store-level C2SP `XAES-256-GCM` record encryption, HMAC-SHA256 key commitment, and domain-separated AAD construction.
- **`fs.go` & `fs_{unix,linux,darwin,freebsd,windows}.go` (`pwritev_linux.go`)**: Closed-set filesystem seam (`FS`, `Dir`, `File`, `OSFS`, `ConfinedFS`, `NoSyncFS`) isolating every OS syscall for cross-platform portability, fault injection, and deterministic crash modeling.

Keeping `wal` as one flat package avoids internal interface indirection and cross-package slice copies on the sub-microsecond hot path while exposing a clean, dependency-light API to storage engines and consensus systems.

---

## 1. Shared Multi-Stream Physical Log

### What `wal` does
A single `Store` owns one directory of sequential `.seg` files and multiplexes an arbitrary number of independent `uint64`-identified streams onto that physical log. Each stream has its own `1`-based entry index space, five-word atomic `Cell` register, compaction floor with opaque recovery metadata, and lifecycle state (active, sealed, or removed). Appends from different streams interleave in arrival order and share segment `fdatasync` barriers.

### Why
- **Batch-amortized durability:** Multi-group consensus nodes (such as multi-group Raft) and partitioned storage engines routinely host hundreds or thousands of independent shards on one NVMe device. Multiplexing them onto one log turns `N` independent per-stream `fdatasync` calls into a single shared flush barrier.
- **Zero-cost stream lifecycle:** Creating a stream requires zero directory mutations or file allocations (the first `Append`, `Install`, or `Seal` brings it into existence), and retiring a stream writes one small tombstone record (`Remove`), after which the `uint64` ID can be reused cleanly.
- **Unified operational footprint:** File descriptors, preallocated disk slack, pre-warmed spare segments, and hot-tail cache memory are budgeted once per store rather than multiplied by shard count.

### Why alternatives were rejected
- **One WAL file or directory per stream:** Scales poorly past a few dozen streams — file descriptor usage explodes, preallocated tail slack multiplies by stream count, directory `fsync` traffic spikes on shard creation and deletion, and concurrent small writes across shards degrade into random multi-file `fdatasync` storms.
- **Layering streams over a general-purpose B-tree or LSM engine:** Indexing every WAL append inside a B-tree or LSM introduces multi-level write amplification, background compaction stalls, and extra serialization layers on the critical durability path that the WAL itself exists to protect.

---

## 2. Preallocated Segments, Per-Life Seeded XXH3 Chains, and Zero-Erasure Recycling

### What `wal` does
Every segment file (`%016d.seg`) is preallocated to the store's immutable `SegmentSize` (default `64 MiB`) via `fallocate` (or platform equivalent) and zero-filled once before first entering service. Each segment begins with an 80-byte Format v2 header storing a fresh 64-bit CSPRNG `chain_seed` (`[56:64)`), the store's immutable `segment_size` (`[64:72)`), and, in the final 8 bytes (`[72:80)`), a strictly increasing 64-bit segment `epoch` equal to the file's sequence number (`1..9999999999999999`). Every record frame (`u32 plen | u64 digest | body`) chains its `XXH3-64` digest from the previous frame's digest, seeded at record 0 by `XXH3-64(le64(chain_seed) || le64(epoch))`.

When compaction reclaims an old segment, `wal` renames it into a bounded recycle pool (`%016d.pool`, up to `Options.PoolDepth`) instead of deleting it. When rotation brings a `.pool` file back into service under a new, strictly higher `seq`, `wal` rewrites only the 80-byte header with a fresh CSPRNG `chain_seed` and the new `epoch` — without truncating or re-zeroing the file body. On reopen, `Options.SegmentSize == 0` inherits `segment_size` from surviving headers (while a mismatched non-zero `Options.SegmentSize` refuses with `ErrSegmentSizeMismatch` before mutating any files), and any `.pool` file whose origin `seq` collides with a surviving `.seg` file or whose physical size disagrees with `segment_size` is unlinked after establishing the sequence watermark.

### Why
- **Metadata-free data flushes:** Because segment size never changes after creation and unwritten extents are converted to written extents upfront, hot-path `pwrite` + `fdatasync` calls overwrite already-allocated blocks and never force the filesystem journal to commit inode size or extent-allocation updates.
- **Cross-life and cross-store frame isolation without re-zeroing:** Because every segment life mints an unpredictable 64-bit CSPRNG `chain_seed` mixed with `epoch`, neither leftover previous-life frames nor verbatim payload bytes copied from another WAL or life at the same `epoch` and offset can verify after a `.pool` file is recycled. Recycling a 64 MiB segment therefore costs one rename, one 8-byte CSPRNG draw, and one 80-byte header write rather than 64 MiB of zero-fill I/O.
- **Torn-header ordering safety:** Placing `epoch` in the last 8 bytes of the 80-byte header ensures that any prefix-torn header rewrite on a recycled file leaves the old `epoch` intact until `chain_seed` and `segment_size` have already been overwritten, allowing crash recovery to recognize an incomplete header rewrite as unacknowledged rotation residue and discard it safely.

### Why alternatives were rejected
- **Append-growing files without preallocation:** Every append extends the file's inode size, turning `fdatasync` into a filesystem metadata journal commit on ext4/XFS/APFS and severely degrading tail latency.
- **Unlinking reclaimed segments and creating fresh files on every rotation:** Forces continuous filesystem extent allocation, zero-fill write amplification, and journal churn during steady-state throughput.
- **Re-zeroing recycled segments or stamping per-record epoch fields:** Re-zeroing wastes half of device write bandwidth on zeros, while adding per-record epoch headers bloats every small record when the chained XXH3 seed already binds the segment epoch into every frame for free.

---

## 3. Truncation-Free Crash Recovery and Nonce-Bearing Adoption Marks

### What `wal` does
Every sealed (non-final) segment has its exact record-area end stamped into header offset `48` (`seal_point`) and flushed durably *before* the successor segment's directory entry is synced. On `Open`, every non-final segment must verify cleanly and stop at its exact `seal_point` in both directions (stopping early means lost records, while a valid frame sitting at `seal_point` means a regressed stamp — both refuse open with `ErrCorrupt`).

In the final segment, `seal_point` is untrusted and replay walks frames until the first zero-length sentinel (`plen == 0`), EOF, or digest mismatch. `Open` **never truncates** the final segment. Instead, if the segment has room, `Open` adopts it in place by writing a 9-byte `adopt` record containing a 64-bit CSPRNG nonce at the chain stop before resuming appends (or seals it immediately and rotates if fewer than `21` bytes — `61` when encrypted — remain, except at the 16-digit sequence ceiling where the full terminal segment is retained active and unmarked for reads while writes refuse rotation with `ErrSequenceExhausted`).

### Why
- **Identical retries:** A leader may resend the exact entry lost in a crash. Rewriting it at the same offset under the same seed would reproduce its digest and could validate stale frames beyond it. The random `adopt` mark changes the chain seed even for byte-identical retries.
- **Repeated crashes:** Before the next flush, a later write could survive the loss of the mark. Even four bytes from a lazy cell write can complete the index of a torn `Install` and make a previously discarded floor take effect. In durable mode, `Open` pays one file sync per in-place adoption before exposing the store. A crash during that sync may tear the mark, but no later record has been written yet.
- **Repeatable recovery:** Recovery preserves every verified record before the chain stop. A mark that fails verification stops the scan, and a verified adoption mark has no effect on the recovered stream state.

### Why alternatives were rejected
- **`ftruncate` on recovery:** Alters file size (defeating fixed-size preallocation), fails to erase stale previous-life bytes unless re-extended and zeroed, and mutates the recovery image destructively before the new life has committed anything.
- **External `CURRENT` / manifest checkpoint file:** Adds a second multi-file atomic coordination protocol whose own torn writes or lost directory syncs become a new failure mode, whereas a self-describing directory of numbered `.seg` files with pre-dirent seal stamps recovers deterministically from filesystem state alone.

---

## 4. Write-Time Rewind Fold, Sparse Provider Ranges, and Hot FIFO Ring Cache

### What `wal` does
`wal` maintains two complementary in-memory structures for reads:
1. **Sparse provider ranges (`index.go`):** For each live stream, `st.prov` stores disjoint ascending index intervals `[lo, hi]` mapping each range to the single authoritative `(seg, samples)` that serves it. Whenever an append rewinds `i <= last`, `foldAppendLocked` trims or drops superseded intervals at write time. Within a large continuous run in one segment, `wal` records a `provSample` (`idx, off, seed, recSeq`) every `32 KiB`, so cold reads binary-search to within `32 KiB` of any target index and use `peekAppend` to skip interleaved records of other streams without decoding their entries.
2. **Hard-budgeted FIFO ring tail cache (`cache.go`):** Newly appended batches within the per-batch admission limit (`1/8` of `Options.CacheBytes` for budgets `>= 512 KiB`, default `16 MiB`) enter per-stream power-of-two circular rings backed by reference-counted write-once payload slabs (`<= 64 KiB` for shared bump and chunked multi-entry slabs, or an individual slab up to the per-batch admission limit for single entries larger than `64 KiB`). `Options.CacheBytes` (reported by `Metrics().CacheBytes`) is a strict store-wide retained-capacity ceiling across all cache-owned storage: full payload slab capacities (`cap(buf) + header` while referenced, with `buf` released when the last referencing slot or bump cursor drops and up to `512` recycled 32-byte slab headers charged in `freeSlabs` and popped first under budget pressure), full ring backing arrays (including unused slots, shrinking sparse or emptied rings), reusable idle stream containers (evicted FIFO before any live entry), min-heap slice capacity, and stream-map slot peak. Reads (`Epoch`, `Entries`) execute under `index.mu.RLock` without acquiring an inner cache mutex, and both write admission and `Entries` reads detach payload bytes from caller slices. Cold segment reads bound cached idle read file descriptors via an LRU handle table decoupled from logical snapshot pins.

### Why
- **Tiny memory footprint at arbitrary log depth:** A stream holding millions of entries across gigabytes of uncompacted segments occupies only one `provRange` per segment plus one 32-byte `provSample` per 32 KiB of log — kilobytes of RAM rather than hundreds of megabytes.
- **Zero-chimera linearizable reads:** Folding rewinds at write time plus tracking a per-stream rewind/recreation generation counter (`st.gen`) ensures `Entries` never splices pre-rewind cold entries with post-rewind hot entries, even while reads execute concurrently without blocking writers.
- **Hot-tail speed without retention hazards:** Consensus followers and streaming consumers read the live tail almost exclusively. Serving hot hits from the ring cache under `index.mu.RLock` reaches multi-GB/s throughput with zero reader-to-reader mutex contention, chunked reference-counted write-once slabs keep single-entry appends at `0 allocs/op` without allowing lone surviving entries or empty rings to pin uncharged backing allocations, and detached copies isolate cached bytes completely from caller buffer reuse.

### Why alternatives were rejected
- **Dense per-entry `(seg, offset)` array in RAM:** Consumes `16–24` bytes per entry across all streams, causing OOMs when a slow follower or analytical consumer falls millions of entries behind compaction.
- **Unindexed segment scanning on cache miss:** Scanning from the start of a 64 MiB multi-stream segment on every cold `Entries` or `Epoch` read creates multi-millisecond latency spikes when streams interleave heavily.
- **Zero-copy read slices aliasing internal cache buffers:** Returning raw pointers into a mutable cache ring creates silent data races and corruption whenever callers mutate returned slices or concurrent compactions/rewinds recycle cache memory.

---

## 5. Dual Flush Engines and Split Durability Classes

### What `wal` does
`wal` decouples record serialization (`appendSubmit`) from flush waiting and offers two flush engines:
- **Wave mode (`Options.Pipe == false`, default):** Uses zero background goroutines for synchronous `Append` calls (starting a lazy completion driver on the first uncovered `AppendAsync` registration and parking it as soon as pending async demands catch up). One waiter leads a `fdatasync` wave while concurrent arrivers write records and coalesce naturally behind it for the next wave.
- **Pipelined mode (`Options.Pipe == true`):** A dedicated flusher goroutine runs `fdatasync` waves back-to-back behind a growth-clocked batching window (`Options.SyncWindow`: adaptive `FlushEMA / 3` clamped to `[100µs, 2ms]` by default, fixed `> 0`, or eager `< 0`) that engages immediately on concurrent bursts and exits one step after arrivals stop, trading leadership handoff for a bounded batching delay that amortizes flushes under high-fanout concurrent disk load.

For `Durable` writes, `Append` waits for flush coverage while `AppendAsync` (always durable) ends the stream's serialized write region at submission, returning a store-wide monotone `seq` and a single-shot completion channel paired with lock-free `Store.DurableSeq()` (with `Store.Close()` draining accepted `AppendAsync` completions through its final flush). Cell-only `Append` writes may specify `Lazy` to skip waiting for their own durability.

A wave publishes coverage only through the sequence it captured before flushing. Rotation holds the write lock while sealing the old segment, so a successful seal flush covers every record through its end, including `Lazy` cells. The record that triggered rotation hasn't been written yet. Before closing the old file or provisioning its successor, the unpoisoned store updates `DurableSeq()` and sends `nil` to the pending async completions covered by the seal, in submission order per stream. `Scrub` uses the same watermark to decide whether superseded records still matter for recovery.

Both `Metrics().LastWave` and `FlushEMA` sample ordinary flush waves only, so segment seals neither skew latency estimates nor alter wave or pipe batching hysteresis.

### Why
- **Flush leadership and overlap:** Both engines release the write lock before flushing a wave, so new record writes overlap in-flight flushes in either mode. Wave mode hands leadership directly to waiting callers (and parks its lazy `AppendAsync` driver whenever caught up), avoiding background goroutine round-trips on low-concurrency workloads. Pipe mode uses a dedicated flusher to eliminate leader-handoff wakeup jitter at the cost of its bounded batching window under high concurrent fanout.
- **Cheap commit-index heartbeats:** In consensus protocols, leader commit-index advances often arrive without new log entries and can safely regress to the previous durable value across a power loss. Allowing cell-only `Lazy` writes avoids an `fdatasync` on every commit-only heartbeat while keeping entry+state writes strictly atomic and durable.

### Why alternatives were rejected
- **Fixed blind timer group-commit (`time.Sleep(1ms)` on every write):** Penalizes uncontended single-stream writes with an artificial 1 ms latency floor even on sub-100µs NVMe devices. `wal`'s `waveFormation` and `shouldWaitWindow` gates bypass batching completely on an idle store's lone append (`pending <= 1 && lastBatch <= 1`); only the first lone append arriving immediately after a multi-record burst (`lastBatch > 1`) pays at most one quiet stability step before `lastBatch` resets to `1` and zero-delay lone appends resume.
- **`io_uring` or pluggable cloud/object storage backends:** `pwrite` / `pwritev` + `fdatasync` saturates local NVMe bandwidth without `CGO` or Linux-only kernel version fragility, and `wal`'s crash-recovery invariants rely directly on local POSIX/Win32 atomic block and directory semantics (`fs.go`) that object stores do not share.

---

## 6. Prefix-Only Space Reclamation and Automatic Metadata Pin Refresh

### What `wal` does
Segments are reclaimed strictly from the oldest sealed prefix forward whenever `SetFloor`, `Install`, or `Remove` advances compaction state:
1. A sealed segment is eligible for reclamation only when every live stream's non-superseded entries in that segment sit at or below the stream's current `floor` *and* the segment is not the sole authoritative holder of any live stream's newest `Cell`, unified `floor`/`install` summary, or `seal` record (its metadata **pins**).
2. Before renaming/removing any victim segment, `removeDeletable` flushes pending records up to the reclamation watermark (`s.sync(target)`), fences condemned segments against new cold pins, immediately reclaims the unpinned prefix ahead of any in-flight cold read or `ScanLive` pin (moving files into `.pool` or unlinking overflow behind a directory `fsync`), and defers any pinned suffix to a lazy background worker that retries automatically as blocking reader pins drain — allowing `ScanLive` callbacks to call `SetFloor`, `Install`, or `Remove` without deadlocking against their own snapshot pins.
3. When the oldest non-deletable sealed segment's entries are all below floor and *only* stale metadata pins from idle streams block reclamation, `Store.refreshPins` automatically re-emits those streams' current cell, floor/install summary, or seal records into the active segment (serialized against `Remove` via `refreshMu` and gated by revision/index so stale re-emissions can never regress newer concurrent writes or strand orphan pins) and continues across consecutive stacked idle-pinned segments in a single trigger.

### Why
- **Sequential log integrity without write amplification:** Prefix-only reclamation never rewrites or relocates live entry payloads.
- **No "one idle shard wedges the entire disk" failure mode:** In multi-stream logs, a single quiet configuration stream whose state cell or floor record was written three days ago would otherwise pin segment `1` — and every gigabyte of segments behind it — forever. Automatic pin refresh relocates kilobytes of idle stream metadata so old segments recycle continuously.

### Why alternatives were rejected
- **Log-cleaning / live-entry garbage collection across arbitrary middle segments:** Copying live entries out of 50%-dead middle segments adds severe background read/write amplification, complicates crash-recovery replay ordering, and is unnecessary when consumers expose oldest-blocker visibility (`Store.ReclaimBlockers`) to flush lagging shards.

---

## 7. Store-Level C2SP `XAES-256-GCM` Encryption-at-Rest

### What `wal` does
When `Options.EncryptionKey` is configured with a 32-byte key, `Open` mints a 16-byte CSPRNG `wal_id`, computes a 16-byte key commitment `key_check = HMAC-SHA256(key, "greatliontech-wal-v1-keycheck" || wal_id)[:16]`, and stores both in every segment's 80-byte header. Every record payload (`append`, `floor`, `tombstone`, `seal`, `install`, and `adopt` alike) is encrypted with C2SP `XAES-256-GCM` using a 192-bit CSPRNG-rooted nonce (`128-bit` CSPRNG epoch prefix seeded on `Open` and rotated automatically after `2^32` seals, paired with a strictly increasing `64-bit` per-epoch counter) and domain-separated `AAD = "wal1" || wal_id || u64(segment_epoch) || u64(record_seq)`. The outer `XXH3-64` chain hashes the sealed ciphertext (`ciphertext || tag || nonce`).

### Why
- **Nonce-misuse elimination across crash restarts with amortized subkey derivation:** With 96-bit AES-GCM nonces, unpersisted deterministic counter nonces risk catastrophic keystream reuse whenever a crash-recovered node adopts an unsealed tail segment and writes new records at an ordinal a torn pre-crash write already used. Seeding a fresh 128-bit CSPRNG nonce prefix on every `Open` (and rotating it after `2^32` seals) keeps random prefix collision probability negligible across realistic store lifetimes well below the 128-bit birthday scale (`2^64` independent draws reach ~39% collision probability; realistic lifetime open/rotation counts sit many orders of magnitude lower) with zero persisted nonce-counter state, while sharing the first 96 bits (`N1`) across records within an epoch lets `xaes` cache the derived AES-256 subkey off the per-record hot path.
- **Fast torn-tail vs. tamper discrimination:** Placing the `XXH3-64` chain outside the AEAD body lets replay identify ordinary torn tails and previous-life bytes in nanoseconds via XXH3 mismatch, while any frame whose outer XXH3 chain *verifies* yet fails `XAES-256-GCM` authentication under its exact `(wal_id, segment_epoch, record_seq)` coordinates is proven structural tampering/bitrot (`ErrCorrupt`). Similarly, header `key_check` distinguishes wrong-key opens (`ErrInvalidKey`) from disk corruption upfront.

### Why alternatives were rejected
- **96-bit counter-nonce `AES-256-GCM`:** Counter nonces are unsafe across crash-tail adoption without an extra durable pre-write nonce reservation barrier.
- **Unauthenticated encryption (`AES-CTR` / `AES-CBC`) relying solely on non-cryptographic `XXH3`:** Allows an attacker with disk access to forge valid `XXH3` digests over chosen ciphertext bit-flips or splice records across segments and stores.

---

## 8. Sticky Poison Latch vs. Scoped Read Refusals

### What `wal` does
`wal` separates errors into two strict categories:
1. **Append-path device faults and load-bearing scrub refutations latch (`Poisoned() == true`):** Any I/O error on record writes, segment/directory flushes, segment preallocation, recycle-pool renames into service, or a `Store.Scrub` refutation against the active segment or a sealed segment whose superseding state is not yet flush-covered permanently latches the `Store`. Every subsequent read and write returns the original latched error until the handle is closed and reopened.
2. **Upfront validation, capacity limits, cold-read corruption, dead-segment scrub findings, and post-commit reclamation cleanup errors do not latch:** Invalid arguments, `ErrRecordTooLarge`, `ErrSequenceExhausted`, context cancellation, cold-read checksum/AEAD failures (`ErrCorrupt`), and `Scrub` read errors or findings on already flush-covered dead segments (`Dead: true`) return their error to the caller while leaving the store healthy. Post-commit reclamation `.seg -> .pool` renames and `.seg` unlinks sync any completed prefix of directory mutations, leave remaining obsolete segments queued for retry on the next reclamation pass, and surface failures via `Metrics()` (`ReclaimFailures`, `ReclaimErrorActive`, `LastReclaimError`) without failing a committed `SetFloor`, `Install`, or `Remove` (while directory `fsync` failures remain fatal poisoning faults).

### Why
- **Ordering flush results on the active file:** Overlapping flushes can report a writeback error to just one caller. Before writing the seal stamp or issuing the final flush at `Close`, the store waits for any wave that captured that file to publish its result. If the wave failed, rotation stops and `Close` releases resources without retrying the flush. A wave or seal failure poisons the store without advancing the watermark. If rotation fails after the seal succeeds, the store latches that error but retains the published coverage and successful completions.
- **Defeating the Linux `errseq_t` page-cache trap:** After a failed `fdatasync` on modern kernels, dirty pages may remain readable in the OS page cache even though the disk rejected the write and cleared the dirty bit — so a subsequent `fdatasync` can return `0` (`OK`) and post-fault reads can serve phantom entries or state cells that will vanish on reboot. Refusing both reads and writes after a write/flush fault prevents split-brain durability illusions and forces clean recovery from disk via reopen.
- **Zero false outages on localized cold bitrot:** Because every cold read and scrub pass verifies its own XXH3 chain and AEAD tag end-to-end, a bit-flip in an old cold segment or an already-unpinned dead segment cannot silently corrupt unrelated streams or hot state — surfacing `ErrCorrupt` to the caller without taking down the live write path.

### Why alternatives were rejected
- **Retrying `fdatasync` in place after an I/O error:** Unsafe on Linux `>= 4.13`, where a second `fdatasync` on the same fd can report success after the kernel dropped failed writeback pages.
- **Panic-on-IO-error or global process abort:** Prevents multi-tenant servers from isolating a single failed disk mount, logging `Metrics().PoisonCause`, fencing leadership cleanly, and re-replicating onto healthy storage.
