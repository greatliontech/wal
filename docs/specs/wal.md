# The WAL

A shared, multi-stream, segment-based write-ahead log. One store serves
many independent record streams from one physical log: appends from all
streams interleave in shared segment files and share flush barriers, so
the cost of durability is paid per batch, not per stream. The store is
consumer-agnostic: nothing in this contract names any particular
replication or storage protocol.

This is the top-tier contract for the store on 64-bit host platforms
(Linux, macOS, FreeBSD, and Windows). Code conforms to this document,
never the reverse; divergences route through the spec-amend channel.

## 1. Vocabulary

**stream** (term): an independent logical log inside the store, named by
a `u64` stream id. Streams are cheap: creation is implicit (first
append), removal is a single record, and ids are reusable after removal.

**entry** (term): one indexed element of a stream: `(index u64, epoch
u64, tag u8, payload bytes)`. `index` is the store's ordering key within
the stream. `epoch` and `tag` are stored and served verbatim; their
semantics belong to the consumer.

**state cell** (term): one small per-stream register: five `u64` words
plus a store-assigned revision. Word semantics belong to the consumer;
the store contracts only atomicity (a cell write is all-or-nothing) and
revision ordering (REQ-wal-revision-order).

**revision** (term): the store-assigned ordinal of a state cell write,
assigned monotonically per stream at write time.

**floor** (term): a stream's compaction lower bound: entries at or below
the floor are logically deleted. The floor record carries `(index,
epoch, meta)` — the epoch of the entry at the floor, preserved because
that entry's bytes may be reclaimed, and the caller's floor metadata:
the recovery summary at the floor, retained because recovery state
whose log context is reclaimed must ride the record that reclaims it
(for example, replica membership or shard compaction state at the floor).

**tombstone** (term): a stream's removal record. After a tombstone, the
stream reads as never written, and every earlier record of that stream
is dead.

**seal** (term): a stream's fencing record. After a seal, the stream
refuses appends (reads, floor raises, and removal stay legal) until a
tombstone retires it.

**acked** (term): an operation whose durability commitment has completed
— a synchronous call returning success, or an accepted `AppendAsync`
whose completion channel has resolved nil (even if unread) or whose
returned flush seq has been covered by a successful flush barrier
(`DurableSeq() >= seq` while `Poisoned()` is false). Durability
guarantees attach to acked operations per their class (§4).

**segment** (term): one physical log file: a fixed-size, preallocated
file holding a header and a chain of records.

**rewind** (term): an append starting at an index at or below the
stream's last: the entries from that index onward are replaced, and the
store serves the new entries, never the displaced ones.

**pin** (term): a record that blocks reclamation of the segment holding
it: the newest holder of a live stream's state cell, floor, install, or
seal record.

## 2. Store operations

Same-stream writes are caller-serialized while reads are linearizable
and concurrent with all stream operations; the full concurrency contract
is §7 (REQ-wal-concurrency). The operation semantics of this section are
pinned end-to-end by `TestConformance` (every store behavior below,
driven against a model oracle).

**REQ-wal-append** (behavior): `Append(stream, entries, cell?, class)`
and `AppendAsync(stream, entries, cell?)` MUST append zero or more
entries and optionally write the state cell as one record, under these
acceptance rules:

- Entries are contiguous ascending in `[1, math.MaxUint64)`, start at
  an index `i ≤ last(stream)+1`, and do not lie wholly at or below the
  floor (such an append is rejected).
- Appending at `i ≤ last` is a rewind: the entries from `i` onward are
  replaced, and the store serves the new entries, never the displaced
  ones, regardless of file order (REQ-wal-rewind-authority).
- `Append` selects `class` (`durable` or `lazy`, with `lazy` accepted
  only on cell-only writes carrying no entries, REQ-wal-split-cell),
  whereas `AppendAsync` is always durable and carries no class parameter.

**REQ-wal-durable-class** (behavior): a `durable` `Append` MUST return
nil — and an accepted `AppendAsync` completion channel resolves nil —
only after its record is flush-covered (REQ-wal-acked-durable).

**REQ-wal-lazy-class** (behavior): a `lazy` append MAY ride unflushed
until the next durable barrier; its loss corridor across a crash is
REQ-wal-lazy-corridor.

**REQ-wal-setfloor** (behavior): `SetFloor(stream, index, meta)` MUST
raise the floor under these rules: `index` above the current floor and
at most `last(stream)`; at-or-below the current floor reports
already-compacted; above `last` is a caller contract violation; the
floor record's epoch is derived by the store from the entry at the
floor (REQ-wal-record-payloads); `meta` is retained verbatim as the
stream's floor metadata and served back until a later floor-raising
record replaces it or a tombstone retires the stream — floor and
install records feed one metadata fold, resolved by highest record
index, never file order. Raising the floor is the trigger for space
reclamation (§6).

**REQ-wal-install** (behavior): `Install(stream, index, epoch, meta)`
MUST atomically, as one record: raise the stream's floor to `index`
(`1 ≤ index < math.MaxUint64`) with the supplied `epoch` (the entry at
the floor need not exist — installation is the one floor raise legal
past `last(stream)`, and past `last` the floor becomes the last), and
durably retain `meta` verbatim as the stream's floor metadata (the
shared fold of REQ-wal-setfloor), served back until a later
floor-raising record replaces it or a tombstone retires the stream.
Entries above `index` are untouched — the rewind authority governs
their supersession exactly as for any append — so installation is
monotone and replay-order-robust like a floor raise (a re-emitted
pin record can never displace records that logically followed). The
state cell is untouched; the record is flush-covered before Install
acks, pins its segment like a floor record, and a sealed stream
refuses it (REQ-wal-seal).

**REQ-wal-record-size** (behavior): `Append`, `AppendAsync`, `SetFloor`,
and `Install` MUST reject any record whose framed byte length `wireLen`
exceeds `min(SegmentSize - 80, 12 + math.MaxUint32)` upfront with a
typed, non-poisoning `ErrRecordTooLarge` before rotating segments or
mutating state cells, provider index, entry cache, or stream metadata.
The framed byte length `wireLen` comprises the 12-byte frame header,
plus 40 bytes of `XAES-256-GCM` ciphertext overhead when encryption is
enabled (REQ-wal-encryption), plus the record payload (`14` bytes +
`48` bytes when `cell != nil` + `21 × len(entries) + Σ len(Payload)`
for `Append`/`AppendAsync`, or `29 + len(meta)` bytes for `SetFloor`
and `Install`).

**REQ-wal-remove** (behavior): `Remove(stream)` MUST write the
tombstone flush-covered before acking, reset the stream to the
never-written state (`First == 1`, `Last == 0`, no state cell, floor
metadata, or seal), and reclaim whatever the removal unblocked;
recreating the same id follows the identical starting-index rule as a
never-written stream (the first entry starts at index `1` unless a
higher floor is first established with `Install`).

**REQ-wal-seal-op** (behavior): `Seal(stream)` MUST durably fence the
stream: the seal record is flush-covered before Seal acks; reads,
SetFloor, and Remove stay legal (a fenced stream can still be drained,
compacted, and retired); sealing is idempotent; sealing a never-written
stream fences the id preemptively. The cross-restart refusal property
is REQ-wal-seal.

**REQ-wal-reads** (behavior): the read operations MUST serve
linearizably with respect to completed and concurrent stream operations
as follows, never requiring a flush and never blocking behind flushes
or appends to other streams:

- `First(stream)`: floor+1.
- `Last(stream)`: the last index.
- `Epoch(stream, index)`: defined for `floor ≤ index ≤ last`; at the
  floor it serves the floor record's epoch.
- `Entries(stream, lo, hi, maxBytes)`: serves `[lo, hi)` above the
  floor as an atomic logical snapshot (never splicing displaced
  pre-rewind entries with post-rewind entries); `maxBytes` is accounted
  at each entry's persisted size (the record's fixed per-entry header
  plus the payload) and the first entry is always included even if alone
  over `maxBytes`; `lo > hi` is a caller contract violation (panics);
  `lo` at or below the floor (including `lo == 0` when `0 ≤ hi`) reports
  `ErrCompacted`; an empty stream (`last == floor`) or `hi` past
  `last+1` reports `ErrUnavailable`.
- `CellOf(stream)` and `FloorMeta(stream)`: the current state cell and
  the newest floor metadata.
- `Sealed(stream)`: the fence's read-side view.
- `Streams()`: the sorted ascending slice of all live (non-tombstoned)
  stream identifiers holding any live state across entries, floor, or
  installation, a published state cell, or an active or preemptive
  seal; never-written streams, removed streams, and streams touched
  only by rejected writes are excluded.
- `ScanLive(ctx, fn)`: captures an atomic point-in-time snapshot of all
  streams' live entry ranges above their floors and delivers every live
  entry `(floor, last]` in strictly ascending `Index` order per stream
  in a single sequential pass across the referenced segments (emitting
  no compacted, tombstoned, or rewind-superseded entries), detaching
  entry payloads from internal scan buffers, honoring `ctx` cancellation
  between reads without latching the store, stopping early with `fn`'s
  error if `fn` returns non-nil, and permitting `fn` to invoke store
  write operations (or wait on concurrent writers) under §7's
  same-stream serialization and `Close` rules without deadlocking
  against the scan's held snapshot pins (§6.1).

**REQ-wal-close** (behavior): `Close` MUST flush any not-yet-flushed
records — draining all accepted `AppendAsync` completions in per-stream
submission order by publishing final flush coverage to `DurableSeq` and
their completion channels (without waiting for callers to read them),
making lazy cell writes durable, and latching poison (resolving pending
completions and `Close` with the original flush error without advancing
`DurableSeq`) if the final flush fails (except in the no-flush mode,
REQ-wal-noflush-mode, where device flushes are elided) — then release
the store; crash durability before a clean close remains defined by
acked classes, and on an already-poisoned store `Close` skips the final
flush, releases handles, and returns the latched cause. `Close` is
idempotent. Once `Close` begins, every operational read (`First`,
`Last`, `Epoch`, `Entries`, `CellOf`, `FloorMeta`, `Sealed`, `Streams`,
`ScanLive`, `ReclaimBlockers`), write (`Append`, `AppendAsync`,
`SetFloor`, `Install`, `Seal`, `Remove`), and `Scrub` reaching the store
refuses loudly with `ErrClosed` (with any sticky poison latch taking
precedence per REQ-wal-poison-latch) — a released store is a refusal
state, never undefined behavior — while the observability surface
(`Stats`, `Metrics`, `FlushSignal`, `FlushEMA`, `DurableSeq`,
`Poisoned`) stays readable.

> `Stats` and `Metrics` are the observability surface (§9).

## 3. Persisted format

Everything in this section is observable across a restart and is
contract.

**REQ-wal-endianness** (wire): every integer in the persisted format
MUST be little-endian.

### 3.1 Directory layout

**REQ-wal-dir-layout** (wire): the store MUST own one directory whose
files are exactly these shapes, the live log being the `.seg` files in
seq order:

| Name | Meaning |
|---|---|
| `%016d.seg` | a segment in service (the decimal is the segment seq) |
| `%016d.pool` | a reclaimed segment awaiting recycling |
| `%08d.spare` | a pre-warmed segment not yet in service |
| `LOCK` | an optional advisory lock file on platforms where directory handles cannot be advisory-locked directly |

**REQ-wal-inert-files** (invariant): `.pool` and `.spare` files MUST
carry no live data: deleting either never affects durable state, and
stale spares are removed at open. Deleting a pool file out from under
a running store is a liveness hazard, never a durability one — the
recycle-pool rename is a latch site (REQ-wal-poison-latch), so the
store may poison until reopen.

**REQ-wal-seq-no-reuse** (invariant): segment seqs MUST NOT be reused
across segment lives or allocated past the 16-digit decimal sequence
range `[1, min(10^16 - 1, math.MaxInt - 1)]`: seqs are assigned in
increasing order, the seq watermark taken at open covers `.pool` origins
too, not just live `.seg` names — a pool file renamed back onto a seq it
once held would carry a previous life whose chain verifies under its own
old root, resurrecting reclaimed records (REQ-wal-previous-life's
premise) — and once the watermark reaches `min(10^16 - 1, math.MaxInt -
1)`, any attempt to provision or rotate to a successor segment refuses
with a typed, non-poisoning `ErrSequenceExhausted` before sealing,
closing, advancing the counter, or consuming pool or spare files.

**REQ-wal-single-opener** (behavior): the store MUST enforce exactly
one opener of the directory at a time: open takes a non-blocking
exclusive advisory lock on the directory (or on `LOCK` inside the
directory on platforms where directory handles cannot be locked
directly), held for the store's lifetime, released by Close or opener
death, and refuses with `ErrLocked` when it is already held.

> The exclusion is load-bearing, not hygiene — recovery mutates the
> directory (§5's residue discards, the adoption mark, and the
> no-room adoption seal), so a second opener
> replaying against a live writer's in-flight bytes could durably
> destroy data the first opener then acks.

### 3.2 Segment header

**REQ-wal-segment-header** (wire): a segment MUST begin with this
80-byte header, whose epoch field equals the segment's filename seq:

| Offset | Field |
|---|---|
| 0 | `u64` magic `0x4C41574E4F494C47` ("GLIONWAL") |
| 8 | `u16` format version = 2 (0 is reserved-invalid in EVERY generation) |
| 10 | `u8` recycled flag (0 = fresh file, 1 = recycled) |
| 11 | `u8` encrypted flag (0 = unencrypted, 1 = XAES-256-GCM; REQ-wal-encryption) |
| 12–15 | zero |
| 16–31 | 16-byte `wal_id` — zero when unencrypted; store identifier when encrypted (REQ-wal-encryption) |
| 32–47 | 16-byte `key_check` — zero when unencrypted; truncated HMAC-SHA256 key commitment when encrypted (REQ-wal-encryption) |
| 48 | `u64` seal point — the record-area end stamped at seal; 0 = unsealed |
| 56 | `u64` chain seed — 64-bit CSPRNG seed minted fresh on every segment activation (fresh or recycled) |
| 64 | `u64` segment size — the store's immutable segment size in bytes (`MinSegmentSize <= segment_size <= math.MaxInt64`) |
| 72 | `u64` epoch — equals the segment's filename seq (placed last so a prefix-torn header write leaves the prior epoch intact under REQ-wal-residue-discard until `chain_seed` and `segment_size` have already been written) |

**REQ-wal-seal-point** (wire): the seal point MUST be written when a
segment is sealed (rotation, or the no-room adoption seal performed
in rotation's stead, REQ-wal-final-tail) and made durable by the
seal's flush — strictly before the
successor segment's dirent fsync — so every non-final segment carries
an exact, trustworthy stamp; a final segment's stamp is untrusted (the
header rewrite is volatile until the first record flush,
REQ-wal-residue-discard, so out-of-order block writes can pair a new
epoch with a stale previous-life stamp).

**REQ-wal-prealloc** (behavior): segments MUST be preallocated to the
configured segment size at creation (so data flushes never journal a
size change), with fresh files zero-filled before entering service —
the zeroed tail is the end-of-log sentinel (REQ-wal-chain) — and
recycled files not re-zeroed (their stale bytes are unreadable by
construction, REQ-wal-chain).

### 3.3 Record frame and encryption-at-rest

**REQ-wal-frame** (wire): each record after the header MUST be framed
as `u32 plen | u64 digest | body (plen bytes)`, where `digest` is
XXH3-64 of `body` seeded by the previous record's digest and the
chain is rooted at `XXH3-64(le64(chain_seed) || le64(epoch))`, binding
both the segment header's per-life CSPRNG `chain_seed` and its `epoch`.
When unencrypted,
`body` is the §3.4 record payload verbatim; when encrypted
(REQ-wal-encryption), `body` is the `XAES-256-GCM` sealed record
(`ciphertext || 16-byte tag || 24-byte nonce`, `plen = len(payload) + 40`).

**REQ-wal-chain** (wire): the chain MUST be the format's integrity and
identity mechanism at once:

- `plen == 0` is the explicit end-of-log sentinel (the preallocated
  zeroed tail).
- A digest mismatch means "the log ends here" for this segment: either
  a torn tail (crash mid-write) or a recycled file's previous life,
  whose records were chained under a different root and cannot verify
  under the new one (REQ-wal-previous-life). Recycling therefore needs
  no per-record epoch bytes and no erasure.
- A frame whose `body` verifies under the chain but fails AEAD
  authentication (when encrypted) or fails to parse is structural
  corruption, never a legal end (REQ-wal-corruption-refusal).

**REQ-wal-encryption** (behavior): when configured with a 32-byte
encryption key, the store MUST encrypt every record payload (adoption
marks included) at rest with C2SP `XAES-256-GCM` using 192-bit
CSPRNG-rooted nonces and domain-separated `AAD = "wal1" || wal_id[16]
|| u64(segment_epoch) || u64(record_seq)` (`record_seq` = 0-based
record ordinal within the segment) under these rules:

- Leaving the encryption key empty (`len == 0`) leaves the unencrypted
  path untouched (`encrypted = 0`, zero `wal_id` and `key_check`,
  verbatim frame body, zero cipher overhead); passing a non-empty slice
  whose length is not 32 bytes refuses at open and inspect with
  `ErrInvalidKey`.
- A fresh encrypted store mints a 16-byte CSPRNG `wal_id`, computes
  `key_check = HMAC-SHA256(key, "greatliontech-wal-v1-keycheck" || wal_id)[:16]`,
  and writes both identically into every segment header of the store;
  the caller's key bytes are copied at open so post-open mutation of
  the caller's buffer never affects the store.
- Opening an encrypted store without a key, opening an unencrypted
  store with a key, or opening an encrypted store whose first
  surviving segment's `key_check` mismatches the supplied key refuses
  with a distinguishable key error (`ErrInvalidKey`) — never
  discarding a surviving final segment and never reporting key
  mismatch as corruption.
- Any mismatch of `encrypted`, `wal_id`, or `key_check` in a later
  surviving segment after the store's identity is established, or any
  chain-verified frame whose `XAES-256-GCM` authentication fails under
  its expected `(wal_id, segment_epoch, record_seq)` AAD, is
  structural corruption (refusing open per REQ-wal-corruption-refusal,
  erroring cold reads per REQ-wal-cold-read, and refuting scrub per
  REQ-wal-scrub-verdict).

### 3.4 Record payloads

**REQ-wal-record-payloads** (wire): a record payload MUST be `u8 kind |
u64 stream | kind-specific body` with exactly these kinds:

| kind | body |
|---|---|
| 1 append | `u8 hasCell` \| if 1: `u64 w0..w4, u64 revision` \| `u32 count` \| count × (`u64 index, u64 epoch, u8 tag, u32 len, bytes`) |
| 2 floor | `u64 index, u64 epoch, u32 len, bytes meta` — floor raise with attached floor metadata (REQ-wal-setfloor) |
| 3 tombstone | (empty) |
| 4 seal | (empty) — the stream refuses appends until removed (REQ-wal-seal) |
| 5 install | `u64 index, u64 epoch, u32 len, bytes meta` — floor raise past last with attached installation metadata (REQ-wal-install) |
| 6 adopt | (empty; the stream slot carries a `u64 nonce`) — the adoption mark (REQ-wal-final-tail): folds nothing, exists to diverge the digest chain at a resumed life's boundary |

**REQ-wal-verbatim-payload** (invariant): an entry's stored payload
bytes MUST be identical to the bytes handed to Append, and served
back identical — the store never transforms payloads (no compression,
no encoding, no framing inside the payload); compression lives at the
edges (consumer encoding, wire transit), never in the segment format,
so no format discriminator for transformed payloads can ever be
needed.

**REQ-wal-revision-assign** (behavior): the store MUST assign the state
cell revision monotonically per stream at write time.

**REQ-wal-format-evolution** (wire): a reader MUST refuse an unknown
format version and an unknown record kind (a verified frame with an
unknown kind is structural corruption, REQ-wal-corruption-refusal) —
records are never silently skipped; evolution is additive: new record
kinds or fields arrive together with a version bump, so an old reader
refuses loudly rather than misreading.

> Format version 2 introduces the 80-byte segment header carrying the
> per-life CSPRNG `chain_seed` and immutable store `segment_size`. Any
> incompatible persisted-format change increments the header version so
> readers of either generation refuse loudly rather than misreading or
> discarding incompatible segments.

## 4. Durability model

The store's durability claims are defined against a crash model. The
seam-model crash harness and the deterministic-runtime bubble tier are
both enforcement infrastructure for this spec's durability and
recovery clauses; the bubble arms (crash schedules, recovery
determinism, missing-fsync and corruption sensitivity) run under the
`godst` toolchain (`-tags dst`) as the accepted test policy's DST
invocation.

**REQ-wal-crash-model** (invariant): the durability claims MUST be
interpreted against this crash model of what a power loss may do to
the directory:

- A data write is volatile until a flush barrier (fdatasync) covers it;
  at a crash each volatile write independently survives in full, is
  torn to a prefix, or vanishes — later writes may survive earlier
  ones' loss.
- Directory entries (create/rename/remove) form a queue made durable by
  that directory's fsync; a crash persists a prefix of the queue.
- Data durability is per-inode: a flushed file whose directory entry
  never became durable is lost.

**REQ-wal-dir-chain** (behavior): at open, the store MUST make its own
directory chain durable — fsyncing the log directory's ancestors up to
the filesystem root, or up through an existing caller-provisioned
`ConfinedFS` root boundary (never bootstrapping a missing root or
crossing above it) — with two refusal policies: under an unconfined
filesystem, the first level (the log directory's immediate parent) is
strict for open, sync, and close errors alike, an ancestor above it that
fails to open or close stops the walk best-effort (that level's
durability, and its ancestors', are the deployment's contract), and an
ancestor at any level that opened and fails to sync refuses the open;
under `ConfinedFS`, a missing root fails with `fs.ErrNotExist` and every
level from the log directory's immediate parent up through the root
boundary is strict for open, sync, and close errors alike.

### 4.1 Acked-durable

**REQ-wal-acked-durable** (invariant): after a crash, recovery MUST
yield for every stream a state consistent with the acked and
flush-covered write history:

- Every acked durable append (a synchronous `durable` `Append` that
  returned nil, or an accepted `AppendAsync` whose completion resolved
  nil — even if unread — or whose flush seq was covered by a successful
  flush barrier / `DurableSeq()` observation) is present (entries and
  state cell).
- Any unacked in-flight or pipelined append is present in full or absent
  — never partially (REQ-wal-record-atomic); "present" includes its
  rewind effect.
- For each stream, recovered entries match replay of an ordered prefix
  of its submitted write history through at least every acked or
  flush-covered append, optionally extended by zero or more subsequent
  accepted or in-flight appends in submission order without gaps (with
  rewinds, floor raises, installations, seals, and removals applied in
  order).

**REQ-wal-record-atomic** (invariant): one Append call's state cell and
entries MUST persist all-or-nothing: they are one record, indivisible
in the file (the split-cell clause, REQ-wal-split-cell, admits exactly
the cell-ahead direction and nothing else).

### 4.2 Lazy appends

**REQ-wal-lazy-corridor** (invariant): an acked `lazy` cell write may
be lost at a crash, and the recovered state cell MUST be the
highest-revision cell among the records the crash left surviving, its
revision at least the last acked `durable` cell write's and at most the
last write's.

> Consumers choose `lazy` only for cell content whose regression they
> can absorb.

### 4.3 The split-cell clause

**REQ-wal-split-cell** (invariant): the store MAY durably re-emit a
stream's current state cell at any time (pin refresh,
REQ-wal-pin-refresh); because the revision for an in-flight append's
cell is assigned before its record flushes, such a re-emission can
make a written cell durable ahead of its own append's entries, so
recovery may surface the in-flight cell (at its revision) with entries
only through the previous append — while the converse is impossible:
entries never become durable without the cell written in the same call
(one record, REQ-wal-record-atomic).

**REQ-wal-revision-order** (invariant): replay MUST resolve a stream's
state cell by highest revision, never file order.

### 4.4 No-durability mode

**REQ-wal-noflush-mode** (behavior): an explicitly configured no-flush
mode MUST elide every device flush, after which the store makes no
durability claim: a crash may lose any acked write, and may also leave
shapes recovery refuses (e.g. a seal stamp lost while the successor's
dirent survives) — permanent open-refusal is an accepted outcome of
this mode; write and flush errors still poison
(REQ-wal-poison-latch).

> For throwaway data and benchmarking only.

## 5. Recovery

**REQ-wal-deterministic-recovery** (invariant): recovery MUST be a pure
function of the directory contents: repeated opens of the same bytes
yield the same state, and recovery never mutates a record byte at or
below any chain stop (no truncation; the chain stop is deterministic)
— its only mutations are the discard of never-acked residue files
(REQ-wal-residue-discard), stale-spare and excess-pool removal
(REQ-wal-inert-files; spares and pool files hold no live data, so
recovered state is unaffected), the
adoption mark (REQ-wal-final-tail) — written at the chain stop, above
every record byte, so the served state is unchanged; the nonce makes
repeated opens differ in bytes above the stop, never in state — and,
for an adopted segment without room for the mark, the seal it
performs in rotation's stead (the stamp and the successor's
provisioning, REQ-wal-final-tail's no-room clause: the one open-time
sealing path).

### 5.1 Replay

**REQ-wal-replay** (behavior): `Open(ctx, dir, opts)` MUST enumerate
`dir`'s direct child names literally through the locked directory handle
(failing on any directory-listing error, even with partial results,
before acting on the list) and replay `.seg` segments in seq order
(honoring `ctx` cancellation during directory durability walks, replay
scans, and inline segment warming), and within a segment records replay
in chain order until the chain stops (sentinel, short frame, or digest
mismatch), folding records per stream: entries with rewind semantics, floors by maximum index, state
cells by maximum revision, a seal marks the stream sealed, and a
tombstone kills every earlier record of its stream (the seal
included). Adoption marks fold nothing — they feed only the chain.
The seq-order obligation binds the FOLD and the refusal judgment —
the observable replay; verification reads are order-free (each
segment's chain is independently seeded, REQ-wal-chain, so reading
and digest verification may run in any order or in parallel).

**REQ-wal-inspect** (behavior): `Inspect(ctx, dir, opts)` MUST execute a
strictly read-only, zero-mutation replay of `dir` (honoring `ctx`
cancellation during replay scans) — issuing only a read-only `OpenDir`
(enumerating direct child names literally via `ReadNames` and closing
immediately without locking or flushing; failing on any
directory-listing error, even with partial results, before acting on the
list) and `OpenRead` on the filesystem seam (zero directory creation,
file creation, write opens, renames, removals, exclusive locks,
preallocations, or device flushes, succeeding on read-only directories
and `0444` segment files and without conflicting with a live opener's
lock) — returning an error wrapping `fs.ErrNotExist` when `dir` does not exist, an error when `dir` cannot
be opened as a directory, `ErrInvalidKey` on key-length, key, or
encryption-mode mismatch against a surviving segment
(REQ-wal-encryption), the same refusal errors as `Open` on
format-version or corruption violations
(REQ-wal-newer-version-refusal, REQ-wal-corruption-refusal), and
`ErrSegmentSizeMismatch` when a non-zero `Options.SegmentSize` disagrees
with a valid surviving store's persisted segment size, otherwise
returning a `Summary` whose `Streams` reports each live
(non-tombstoned) stream's `Last`, `Floor`, `Sealed`, and `Cell`
(`HasCell`) — empty when no surviving segments or live streams exist —
and whose `TornTail` is `true` iff the final `.seg` file fell to
rotation-crash residue (REQ-wal-residue-discard, including when it is
the sole `.seg` file in `dir`) or stopped at non-zero bytes rather than
EOF or the zeroed-tail sentinel.

### 5.2 Legal chain stops and header discards

**REQ-wal-final-tail** (behavior): a chain stop in the final segment is
the torn tail — the log ends there (the segment's stamp is untrusted,
REQ-wal-seal-point) — and the open MUST adopt the final segment as
the active segment, resuming appends at that stop, writing an
adoption mark (§3.4) at the stop first: a nonce-bearing record that
diverges the digest chain from every value the previous life could
produce. The mark is what makes bytes above the stop dead — they were
never acked (an ack requires the flush that would have advanced the
stop), and without the divergence a byte-identical re-append of a
crash-lost record (the consensus backfill shape) would reconstruct
the previous life's chain values and revalidate its discarded bytes
above. Except in no-flush mode (REQ-wal-noflush-mode), adoption
includes flushing the mark before `Open` returns the store or allows
any subsequent record write, including a lazy one. Without that
barrier a crash could lose the mark but retain enough of a later
write to complete a discarded frame. A failed mark write or flush
refuses `Open` with the original cause. A crash during adoption can
still tear or lose the mark:
replay treats a broken mark as any torn tail and re-adopts under a
fresh nonce. The segment seals once, at its eventual rotation,
which stamps the seal point durably before the successor's dirent
fsync — so every segment that is non-final in a durable directory
state carries an exact stamp, and every future open holds it to the
exact-stop check (REQ-wal-corruption-refusal). An adopted segment
without room for the mark seals immediately instead (rotation's
fresh chain root breaks the reuse the same way) — except when the
sequence watermark has already reached the 16-digit ceiling
(REQ-wal-seq-no-reuse), where `Open` retains the verified final segment
active and unmarked for reads, scans, scrub, and close (because the mark
is the shortest legal record frame, no subsequent write can extend the
undiverged chain without hitting rotation's `ErrSequenceExhausted`
refusal). An open with
nothing to adopt (an empty directory, or one with no surviving segments
after the residue judgment — pool and spare files adopt nothing,
REQ-wal-residue-discard) provisions a fresh active segment (or refuses
with `ErrSequenceExhausted` before mutating files if the sequence
ceiling is already reached; when a final segment at the sequence ceiling
falls to residue behind an already-sealed predecessor, `Open` discards
the residue and adopts that predecessor so acknowledged durable records
remain recoverable).

**REQ-wal-residue-discard** (behavior): a final segment whose header
does not carry this format's magic and a matching epoch is a crash
residue of rotation and MUST be discarded (removed, directory-fsynced)
— except per REQ-wal-newer-version-refusal:

- Between the create-or-recycle rename (made durable by rotation's
  directory fsync) and the first flush of the new life, the header is
  volatile — the file may read all-zero, hold a previous life's header
  with the wrong epoch, or hold garbage. Nothing in it was ever acked
  (acks require a flush, which would have made the header durable
  first).
- A header write torn at exactly the magic/version boundary leaves
  known magic with version 0; version 0 is therefore reserved-invalid
  in every generation, and a version-0 header is torn residue under
  any format — never acked by any writer — judged by the residue
  rules, not the refusal.
- Consequence, shared with every final-header residue shape: header
  rot on a final segment (out of the crash model) is
  indistinguishable from this legal residue and is discarded with it —
  REQ-wal-corruption-refusal's guarantee runs from the first sealed
  (stamped) segment, and the final header's integrity is protected
  only from the first record flush onward.

**REQ-wal-newer-version-refusal** (behavior): any segment of at least
10 bytes carrying the known magic with an unknown nonzero version (`v !=
2 && v != 0`, older or newer) MUST refuse `Open` and `Inspect` (wrapping
`ErrCorrupt`) at any position, final included, before any residue
discard or file removal — a reader never destroys another format
version's segment (it may carry the very records whose refusal semantics
the version number protects); the magic is version-invariant (every
generation keeps it), which is what makes incompatible-format segments
and rotation residue distinguishable even on headers shorter than 80
bytes.

### 5.3 Corruption refusal

**REQ-wal-corruption-refusal** (invariant): corruption MUST refuse the
open with an error wrapping `ErrCorrupt` — never a panic, never silent
data loss, never silently absorbed — on any of:

- a verified frame whose body fails AEAD authentication (when
  encrypted, REQ-wal-encryption) or whose payload fails to parse or
  carries an unknown kind (REQ-wal-format-evolution; unknown versions
  are refused at the header, REQ-wal-newer-version-refusal);
- a non-final segment whose chain does not stop exactly at its seal
  point, or that carries none (REQ-wal-seal-point): an earlier stop
  destroyed records that verified at seal time — entries, cells,
  floors, or tombstones alike, fresh or recycled. "Stops exactly"
  judges both directions: a stamp regressed onto an earlier record
  boundary hides records that verified at seal time just as surely,
  and the verdict is decidable at the one frame sitting at the seal
  point — its digest either verifies under the chain (the chain
  continued; refuse) or refutes continuation (the chain genuinely
  stopped there). That one-frame digest verdict is the sole judgment
  past the stamp: previous-life bytes of a recycled file all lie
  there and are otherwise dead — never folded, parsed, or served;
- a stream whose live window loses provider coverage, judged once
  after the whole replay (the whole-segment-loss shape no per-segment
  check can see; a floor record in a later segment can legitimize a
  hole, so replay order alone never refuses);
- a non-final segment with an invalid header;
- a surviving segment whose encryption flag, `wal_id`, or `key_check`
  disagrees with the store's established encryption identity
  (REQ-wal-encryption);
- a non-canonical `.seg` or `.pool` filename in the store directory
  (REQ-wal-dir-layout);
- a surviving segment whose declared `segment_size` lies outside
  `[MinSegmentSize, math.MaxInt64]`, disagrees with an earlier surviving
  segment's `segment_size`, or is smaller than the segment's physical
  file length or sealed `seal_point`.

The refusal guarantee is scoped to EVIDENCED corruption: damage that
erases every trace of a stream — its records, cells, floors, and
tombstones together, as a wholly vanished segment can — leaves a
self-validating store nothing to contradict, and the stream reads as
never written. This is the same acknowledged-residue class as
final-header rot (§5.2): an external manifest would only relocate
the erasure target, not close it.

**REQ-wal-cold-read** (behavior): read-path corruption (a cold read
whose chain, AEAD authentication, parse, or provider coverage fails
against bytes that verified at open) MUST error the read with an error
wrapping `ErrCorrupt` — it never serves wrong bytes —
without latching the store (REQ-wal-poison-latch): every cold read
verifies independently, so no other served state's trustworthiness is
in doubt.

### 5.4 The background scrub

Bytes that verified at open can rot under a sealed chain or inside the
active segment's already-written prefix while the
store runs; without an audit, the refusal above fires only at the
NEXT open — after the window in which the embedder could have
re-replicated from peers has been wasted. The scrub pulls that
verdict forward.

**REQ-wal-scrub** (behavior): `Scrub(ctx)` MUST provide an integrity
scrub over all in-service segments (honoring `ctx` cancellation
between reads and while waiting for serialization): each sealed
in-service segment is re-verified against exactly the open-time
sealed-segment judgment (REQ-wal-corruption-refusal's header,
encryption identity, chain, AEAD/payload parse, and both-direction
exact-seal-point-stop clauses — never a weaker check: a scrub that
passes what open would refuse merely defers the refusal to the next
open), and the active segment's snapshotted written prefix
(`[0, activeEnd)`) is verified for header validity, encryption
identity, exact chain coverage through `activeEnd`, and AEAD/payload
validity. A pass is observationally pure on healthy segments — it
serves nothing, folds nothing, repairs nothing, writes nothing, and
never blocks the write path (reads are concurrent under
REQ-wal-concurrency); bytes past a sealed segment's seal point or past
the active segment's snapshotted `activeEnd` are not judged. A segment
reclaimed while a pass runs is dead and judged by neither side — a
finding is reported only against a segment still in service at report
time, whereas `fs.ErrNotExist` on a segment still in service is recorded
in `rep.Errors` as a read failure. `Scrub(ctx)` returns a non-nil error
whenever any finding or read failure is recorded
(`len(rep.Findings) > 0 || len(rep.Errors) > 0`), wrapping `ErrCorrupt`
whenever `len(rep.Findings) > 0`.

**REQ-wal-scrub-verdict** (invariant): a scrub finding MUST latch
the store (REQ-wal-poison-latch, with the finding as the original
error) when the refuted segment is still the active segment or still
durably backs served state — it holds a live stream's entries above
the floor, or a pin (the newest state cell, floor, install, or seal
record of a live stream; the reclamation calculus's own judgment,
§6.1), or any unpinning state that moved live data past it is not yet
flush-covered (`> DurableSeq`) — because the store is then serving
state or appending onto an active chain whose durable backing is
refuted, exactly the doubt the latch exists to stop. A finding
against a sealed segment whose superseding unpinning state is fully
flush-covered (`Dead: true`; reclaimable on disk, nothing served or
crash-recoverable depends on it) reports and returns an error
wrapping `ErrCorrupt` without latching — the same discrimination that
keeps REQ-wal-cold-read latch-free, applied to the audit.

Scheduling is the embedder's or the store's: the pass is a
synchronous verb, and a configured cadence (§9) runs it from a
store-owned background loop; the cadence knob is a measured
tradeoff curve like every knob (REQ-wal-config-scale-free — the
interference axis is the write grid under a concurrent pass).

## 6. Space: reclamation, recycling, preallocation

### 6.1 What may be reclaimed

**REQ-wal-reclaim-safety** (invariant): deletion MUST be prefix-only —
a segment is reclaimable only when every stream's live data has moved
past it — with pending metadata records that justify the
reclamation force-flushed before any file is reclaimed, the directory
fsync that persists each completed prefix or full batch of
renames/removes as the reclamation barrier, and any reclaimable suffix
blocked at or behind an active cold-read or `ScanLive` segment pin
deferred without blocking the writer (reclaiming only the unpinned
prefix strictly ahead of the lowest pinned segment so bytes still
referenced by an active reader are never recycled or unlinked, then
automatically retrying deferred physical reclamation as blocking pins
drain even if no later writes arrive):

- every non-superseded entry it holds for a live stream (up to
  `min(maxIdx, last)`, where `maxIdx` is the highest index of the
  stream's final entry-carrying append in that segment) is at or below
  that stream's floor;
- it is not the newest holder of any live stream's state cell record,
  floor-or-install summary record, or seal record (the pins) — where
  "newest" for the unified floor-or-install summary pin is by the
  record's own index, never by file order (a stale re-emission landing
  later in a later segment holds no pin);
- streams dead by tombstone pin nothing (their newest tombstone must
  itself be durable, which Remove guarantees).

> Reclaimed segments are renamed into the bounded recycle pool; pool
> overflow is deleted.

**REQ-wal-reclaim-blockers** (behavior): `ReclaimBlockers(dst)` MUST
return `(dst[:0], 0, nil)` when no sealed segments exist, and otherwise
return `len(sealed)` together with the sorted ascending slice (appended
into `dst[:0]`) of all non-tombstoned stream identifiers whose
non-superseded entry bound in the oldest sealed segment exceeds their
current floor (`floor < min(maxIdx, last)`, where `maxIdx` is the
highest index of the stream's final entry-carrying append in that
segment), excluding streams that reference the oldest sealed segment
solely via stale cell, floor, install, or seal pins.

### 6.2 Pin refresh

**REQ-wal-pin-refresh** (behavior): a segment blocked only by stale
pins (a stream whose state cell, floor, install, or seal record
simply hasn't been rewritten in a long time) MUST be unblocked by the
store re-emitting the current state cell (at its current revision,
REQ-wal-revision-order), authoritative floor or install summary, or seal
into the active segment, then retrying across consecutive stacked
idle-pinned sealed segments in a single reclamation trigger — where
refresh, the one writer of another stream's records, is internally
excluded from racing that stream's Remove (a refresh landing after a
tombstone would resurrect the stream, REQ-wal-tombstone-final). A
refresh racing the pinned stream's own floor raise or installation may
re-emit a superseded record into a later segment; the unified
floor-summary pin and metadata fold gate on the record's own index, so a
stale re-emission neither steals the pin from the authoritative record's
segment nor leaves an orphan pin on the later segment nor regresses the
served floor or its metadata (enforced by
TestStaleFloorRefreshKeepsAuthoritativePin,
TestStaleInstallRefreshKeepsAuthoritativePin, and — for the cell pin,
the variant the public reclamation path itself drives —
TestStaleCellRefreshKeepsAuthoritativePin).

### 6.3 Recycling and warming

**REQ-wal-recycle** (behavior): a rotation MUST prefer, in order: a
pool file, a warmed spare (if pre-warming is on), an inline-created
file — with fresh files preallocated and zero-filled before service,
recycled files warm from their prior life and re-headered (fresh CSPRNG
`chain_seed` and new `epoch`, their stale contents unreadable by
construction, REQ-wal-chain), and the pool never growing past its
configured depth (`PoolDepth < 0` disables pooling, and after
establishing the seq watermark and validating the log `Open` unlinks any
pre-existing `.pool` files whose origin seq collides with a surviving
`.seg` file, whose physical size disagrees with the store's segment
size, or that exceed the configured depth).

## 7. Concurrency contract

**REQ-wal-concurrency** (behavior): the store MUST provide this
concurrency contract:

- Same-stream write operations: caller-serialized over each write
  operation's SERIALIZED REGION; the store's behavior under
  overlapping same-stream write regions is undefined. An append's
  serialized region is its SUBMIT — the record written and indexed —
  which for the async surface ends at AppendAsync's return: the
  flush wait is the store's own, so a same-stream write operation
  while an append's completion is outstanding is legal (the append's
  index effects are fully noted at submit; only overlapping mutating
  regions can diverge). Every other same-stream write verb — floor
  raise, install, seal, remove — spans its whole call (their state
  effects extend past their own flush). The store traps an OBSERVED
  same-stream write-region overlap with a panic — a caller bug made
  loud instead of a silent record-stream/live-state divergence
  (enforced by TestSameStreamOverlapTrapsLoud, both edges: the
  region traps, the outstanding flush does not). Best-effort by
  nature: the trap witnesses overlapping region lifetimes, not every
  interleaving; the write-serialization duty stays the caller's.
  Reads and pin-refresh's sanctioned cross-stream record writes are
  outside the trap.
- The async append surface: `AppendAsync(stream, entries, cell?)` is
  always durable, returns a strictly positive store-wide monotone flush
  seq on acceptance, and resolves its completion channel exactly once —
  nil at flush coverage (including coverage by `Close`'s final flush
  after an accepted return), the poison latch's ORIGINAL error if the
  store poisons (REQ-wal-poison-latch's async surface, including a
  failed final flush during `Close`), or `ErrClosed` only if an
  out-of-contract `AppendAsync` call raced concurrently with `Close`
  after shutdown began. Completions resolve in submission order per
  stream: the durable watermark is monotone, so a resolved completion
  covers every earlier submit of its stream (enforced by
  TestAsyncAppendCompletionOrder, TestAsyncAppendAckAfterFlushOnly,
  TestAsyncAppendPoisonCompletesOutstanding,
  TestAsyncAppendCloseDrainsAcceptedAndPoisonsOnFailedFinalFlush). Flush
  progress for outstanding completions is the store's duty in every sync
  mode (REQ-wal-flush-progress; enforced by
  TestAsyncAppendAloneMakesProgress). Alongside the channels the store
  exposes the watermark itself: `DurableSeq` reports lock-free the
  highest seq a SUCCESSFUL flush has covered — poison and failed close
  never advance it. A watermark-based durability verdict
  (`DurableSeq() >= seq`) is therefore equivalent to the channel's nil
  verdict while the sticky poison latch (`Poisoned`, lock-free) is
  clear; a latched store's verdict — the ORIGINAL error — reaches the
  caller through the channel and `Close`. `FlushEMA` reports the
  observed flush-duration EMA (zero before the first flush) for
  medium-adaptive callers; it is advisory, never a correctness input.
- Different-stream operations: fully concurrent; this is the store's
  purpose. Batching of concurrent appends into shared flush barriers
  is transparent: durability classes hold regardless of which sync
  mode (§9) or batch a record lands in.
- Reads (`First`, `Last`, `Epoch`, `Entries`, `CellOf`, `FloorMeta`,
  `Sealed`, `Streams`, `ScanLive`, `ReclaimBlockers`) are fully
  concurrent with all operations on the same stream and on other
  streams (including writes invoked directly from a `ScanLive` callback
  or waited on by one, subject to the same-stream write-serialization
  and `Close` rules), and are linearizable: a read concurrent with
  `Append` (including rewinds), `SetFloor` (including segment
  reclamation and pool recycling), `Install`, `Seal`, or `Remove`
  observes a single consistent stream state — never panicking when a
  concurrent rewind or `Remove` shrinks `last` below a prior `Last()`
  snapshot, never surfacing raw provider or file-reclamation errors in
  place of `ErrCompacted` or `ErrUnavailable`, never splicing entries
  across a rewind or stream recreation boundary
  (REQ-wal-rewind-authority), and never exposing an unpersisted `Cell`
  from a rejected or failed write.
- `Close` is an operation under the same contract: callers finish
  active operational method calls before calling `Close`, though
  callers need not wait for or read `done` channels from already-accepted
  `AppendAsync` returns (`Close` drains all accepted completions in
  per-stream order through its in-flight and final flush barriers before
  returning). Behavior when an operational method call is still actively
  executing concurrently with `Close` is undefined — undefined, but loud
  and safe: the store never dereferences a released file or zeroes
  cipher keys under an active `Scrub`, a straddled append fails with
  `ErrClosed` and no durability ack — a record already written before
  `Close`'s final flush remains durable, the loud failure withholding
  the ACK, never the bytes (enforced by
  TestCloseStraddleSyncStageFailsLoud; the write-stage refusal by
  TestWriteAfterCloseRefuses), and the active fd is never closed under
  an in-flight flush (enforced by TestCloseWaitsOutInFlightFlush).

**REQ-wal-flush-progress** (invariant): a pending durable operation
MUST make progress to its barrier without waiting on future work:
once its record is written and no covering flush is in flight, the
store initiates one — batching windows (wave formation, pipelined
coalescing) are bounded by observed flush activity, never by the
arrival of later appends. An otherwise-idle store with one pending
durable append acks it.

## 8. Failure modes: the poison latch

**REQ-wal-poison-latch** (invariant): any error on the append path's
effectful operations MUST poison the store — every subsequent
operation, including reads, fails with the original error — and a
poisoned store never serves state whose durability is in doubt (a
possibly-phantom state cell, an entry ahead of a failed flush), the
latch holding after the underlying fault clears, with
reopen-and-replay as the recovery:

- On the path: record writes, flushes, preallocation, the recycle-pool
  rename that brings a pool file back into service, the directory
  fsyncs that cover them, and the scrub's refuted-backing verdict (a
  finding against a segment still backing served state,
  REQ-wal-scrub-verdict).
- Not on the path: upfront caller-input, `ErrRecordTooLarge`
  (REQ-wal-record-size), and `ErrSequenceExhausted`
  (REQ-wal-seq-no-reuse) refusals; a failed warmed-spare rename
  (rotation falls back to inline creation); post-commit reclamation
  renames into the pool and segment removes (neither immediate nor
  deferred cleanup failures latch the store or turn a committed
  `SetFloor`, `Install`, or `Remove` into an error — any completed
  prefix of directory changes in an interrupted batch is still
  directory-synced, remaining obsolete segments stay queued for retry on
  the next reclamation pass, and failures are reported via `Metrics`
  under §9 while directory `fsync`s and pool-to-active rotation renames
  remain fatal under the first clause); read-path corruption, which
  errors only the read (REQ-wal-cold-read); a scrub finding against a
  fully-dead segment, and the scrub's own I/O errors (read errors never
  latch — REQ-wal-cold-read's discipline; an unreadable segment proves
  nothing about its content, only a VERIFIED refutation latches, and a
  genuinely dying device latches through the append path's own writes).
- Only real device faults latch: the store never manufactures one
  from its own teardown — closing the active file waits out in-flight
  flushes (the fd fence), so a flush error can never be a
  self-inflicted bad-descriptor fault (enforced by
  TestCloseWaitsOutInFlightFlush).
- The observability surface (§9: `Stats`, `Metrics`) stays readable on
  a poisoned store — it is how the latch and its cause are reported.

> Rationale for the read latch: after a failed flush on Linux ≥ 4.13,
> the page cache may serve writes the disk never accepted and never
> will (the retried-fsync trap), so post-error reads are not
> trustworthy.

**REQ-wal-error-causes** (behavior): errors MUST surface with their
causes (`EIO`, `ENOSPC`, `EFBIG`, …).

**REQ-wal-error-reading** (behavior): callers MUST NOT interpret a
poisoned store's reads as data loss on disk — the on-disk state is
whatever the durability model says survived.

## 9. Observability and configuration

**REQ-wal-metrics** (behavior): the store MUST serve these metrics,
all under `wal.*`, with metric names as surface (removals or renames
are breaking) and the accounting identity `rotations == recycles +
prewarm_served + warm_stalls`:

- `flushes`, `appends`, `bytes_written`, `live_bytes`, `segments`,
  `pool_depth`, `rotations`, `recycles`, `prewarm_served`,
  `warm_stalls`, `flush_duration_ema`, `flush_in_flight_age`,
  `last_wave`, `cold_scans`, `cache_bytes` (the store-wide retained
  entry-cache capacity charge — counting full payload backing slabs
  once, full ring backing slices including unused slots, reusable idle
  containers, and cache-controlled bookkeeping, never exceeding
  `cache_budget` after any mutation), `cache_budget`, `scrubs`,
  `scrub_bytes`, `scrub_findings`, `reclaim_failures` and
  `reclaim_error_active` (with the most recent original post-commit
  reclamation cleanup error cause retained alongside the monotone
  store-lifetime failure count across later successful retries and after
  `Close`, `reclaim_error_active` clearing once a subsequent pass
  resolves the blocked cleanup, and reader-pin deferral treated as
  healthy non-failure), and `poisoned` (with the latched cause).

**REQ-wal-config-scale-free** (behavior): every configuration knob
MUST be a measured-tradeoff-curve choice with safe zero-value defaults:
segment size (`0` inherits the persisted segment size when surviving
segments exist and defaults to `64 MiB`, `DefaultSegmentSize`, on
creation, with a `256`-byte `MinSegmentSize` lower bound and upfront
zero-mutation `ErrSegmentSizeMismatch` refusal when a non-zero value
disagrees with a valid surviving store), sync mode, pre-warming, pool
depth (`0` defaults to `4`; `< 0` disables pooling), store-wide
entry-cache retained-capacity budget (`0` defaults to `16 MiB`; `< 0`
disables caching), the scrub
cadence (zero = no background scrub; the pass stays callable either
way, REQ-wal-scrub), the optional encryption key (`len == 0` =
unencrypted, `len == 32` = encrypted, any other length refuses with
`ErrInvalidKey`, REQ-wal-encryption), the optional Darwin host-buffer
`fsync` opt-down (`false` = full media durability via `F_FULLFSYNC` on
Darwin; no-op elsewhere), and the no-durability mode
(REQ-wal-noflush-mode) — with the
default sync mode (the zero value) the group-commit wave, whose
formation window is bounded by a fraction of observed flush duration
(REQ-wal-flush-progress), and the alternative a pipelined flusher
whose batching window is configurable (adaptive to observed flush
duration, fixed, or eager — deliberately window-free).

> Measurement provenance for the defaults: the package's own benchmark
> suite (`bench_test.go`, run per its stated methodology).

## 10. Cross-cutting invariants

**REQ-wal-seal** (invariant): a sealed stream MUST durably refuse
further appends: after `Seal(stream)` writes its flush-covered seal
record, every subsequent Append — entries or state cell, either class
— reports sealed, across restarts, until the stream is removed.

> Sealing fences a superseded shard or replica group's log before
> recovery or retirement: a consumer replacing a stream under a new id
> must be able to freeze the old stream through the log itself.

**REQ-wal-rewind-authority** (invariant): a rewound entry MUST never be
served, regardless of file order.

**REQ-wal-tombstone-final** (invariant): a removed stream MUST never
resurrect: the tombstone is flush-covered before Remove acks, and no
later record below it revives the stream — pin refresh included.

**REQ-wal-previous-life** (invariant): a recycled file's stale records
MUST be unreadable in the new life — the chain construction
(REQ-wal-chain) and the seq watermark (REQ-wal-seq-no-reuse) together
guarantee it.
