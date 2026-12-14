# wal

[![Go Reference](https://pkg.go.dev/badge/github.com/greatliontech/wal.svg)](https://pkg.go.dev/github.com/greatliontech/wal)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`wal` is a shared, multi-stream, segment-based write-ahead log for Go (`CGO_ENABLED=0`).

One `Store` multiplexes thousands of independent `uint64`-identified logical streams onto a single physical chain of preallocated segment files so concurrent writers share `fdatasync` durability barriers, segment pre-warming, bounded segment-pool recycling, and hot-tail caching.

## Features

- **Multi-stream shared flush barriers:** Multiplex independent shard, consensus-group, or partition logs onto one physical log directory and amortize device flush latency across concurrent writers.
- **Entries, atomic rewinds, and 5-word state cells:** Each stream combines `1`-based contiguous `Entry` records (`Index`, `Epoch`, `Tag`, `Payload`) with an optional five-word atomic `Cell` register (`Words [5]uint64`) ordered across crash recovery by a monotone per-stream revision. Choose `Durable` for flush-covered writes or `Lazy` for cell-only advances that ride the next durable barrier.
- **Synchronous and pipelined async appends:** Submit synchronous (`Append`) or pipelined (`AppendAsync` + lock-free `DurableSeq()`) writes under appender-led wave flushing (default) or opt into a dedicated background flusher (`Options.Pipe`) for high-fanout concurrent disk workloads with an adaptive, fixed, or eager batching window (`Options.SyncWindow`).
- **Compaction, snapshot installation, fencing, and removal:** Raise a stream's floor with attached recovery metadata (`SetFloor`), atomically install a snapshot floor past the tail (`Install`), durably fence a stream against further appends (`Seal`), or retire and reuse a stream ID (`Remove`). Automatic pin refresh relocates idle streams' metadata records so old segments never wedge reclamation.
- **Preallocated zero-erasure segment recycling:** Fixed-size preallocated segments (`DefaultSegmentSize = 64 MiB`) use CSPRNG+epoch-rooted `XXH3-64` frame chains so reclaimed `.pool` segments re-enter service via an 80-byte Format v2 header rewrite without file truncation or re-zeroing, paired with nonce-bearing adoption marks on crash recovery.
- **Linearizable concurrent reads & single-pass recovery:** Reads (`First`, `Last`, `Epoch`, `Entries`, `CellOf`, `FloorMeta`, `Sealed`, `Streams`, `ScanLive`, `ReclaimBlockers`) run concurrently with writes without blocking flushes. Hot tail reads serve from a byte-bounded FIFO ring cache, cold reads jump directly via 32 KiB sparse provider samples, and `ScanLive(ctx, fn)` streams all live entries across streams in one sequential pass.
- **Encryption-at-rest:** Optional store-level C2SP `XAES-256-GCM` encryption (`Options.EncryptionKey`) with 192-bit CSPRNG-rooted nonces, per-record coordinate-bound AAD, and header HMAC-SHA256 key commitments.
- **Read-only inspection, sandboxing, and online scrubbing:** Replay quiescent store directories strictly read-only without conflicting with a live opener's lock via `Inspect(ctx, dir, opts)`, jail filesystem operations beneath a root boundary via `ConfinedFS`, and re-verify sealed and active segments online via `Store.Scrub(ctx)` or `Options.ScrubEvery`.

## Requirements

- **Go:** `1.27` or newer (`CGO_ENABLED=0`)
- **Platforms:** 64-bit `linux`, `darwin`, `freebsd`, and `windows`
- **Filesystem:** Local filesystem supporting POSIX/Win32 advisory locks and `pwrite` / `WriteFile` (network filesystems such as NFS/SMB are unsupported)

## Installation

```sh
go get github.com/greatliontech/wal
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"os"

	"github.com/greatliontech/wal"
)

func main() {
	dir, err := os.MkdirTemp("", "wal-quickstart-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	ctx := context.Background()
	st, err := wal.Open(ctx, dir, wal.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	// Append entries [1, 2] and update stream 1's 5-word state cell atomically.
	const streamID = 1
	cell := wal.Cell{Words: [5]uint64{1, 0, 2, 0, 0}} // e.g. term=1, vote=0, commit=2
	err = st.Append(streamID, []wal.Entry{
		{Index: 1, Epoch: 1, Tag: 1, Payload: []byte("set x=10")},
		{Index: 2, Epoch: 1, Tag: 1, Payload: []byte("set y=20")},
	}, &cell, wal.Durable)
	if err != nil {
		log.Fatal(err)
	}

	// Read entries [1, 3) and the current state cell.
	ents, err := st.Entries(streamID, 1, 3, math.MaxInt64)
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range ents {
		fmt.Printf("idx=%d epoch=%d payload=%s\n", e.Index, e.Epoch, e.Payload)
	}

	gotCell, ok, err := st.CellOf(streamID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("hasCell=%v commit=%d\n", ok, gotCell.Words[2])

	// Compact prefix through index 1 with attached recovery metadata.
	if err := st.SetFloor(streamID, 1, []byte("checkpoint-v1")); err != nil {
		log.Fatal(err)
	}
}
```

## Core Concepts

### Opening, Inspecting, and Closing

| Function | Behavior |
|---|---|
| `Open(ctx, dir, opts)` | Creates `dir` if missing, acquires a non-blocking exclusive directory lock (`ErrLocked` if already open), syncs its ancestor chain, replays surviving segments in sequence order, and provisions an active segment if needed. Resuming a segment in place writes a nonce mark and, in durable mode, flushes it before returning. |
| `Inspect(ctx, dir, opts)` | Replays `dir` strictly read-only with zero mutations, locks, file creations, residue removals, or device flushes. Succeeds on `0444` files inside `0555` read-only directories and never conflicts with or disturbs a live `Open` writer's lock (if a live writer concurrently reclaims or recycles segments during an unsynchronized `Inspect` pass, `Inspect` may return `fs.ErrNotExist` or `ErrCorrupt`). |
| `(*Store).Close()` | Wait for all calls and async completions before closing. A clean close flushes outstanding writes (making `Lazy` cell writes durable unless `UnsafeNoFsync` is set). On a poisoned store, `Close` returns the original error without flushing again. `Close` is idempotent and releases file handles, background workers, cipher key material, and the directory lock. Once `Close` begins, all operational reads, writes, and `Scrub` return `ErrClosed` (poison latch taking precedence), while observability methods (`Stats`, `Metrics`, `FlushSignal`, `FlushEMA`, `DurableSeq`, `Poisoned`) remain readable. |

All blocking lifecycle and full-scan calls (`Open`, `Inspect`, `Store.ScanLive`, `Store.Scrub`) accept a `context.Context` first (passing `nil` falls back to `context.Background()`). Canceling `ctx` aborts long scans or waits cleanly without poisoning the store.

### Streams, Entries, Rewinds, and State Cells

- **Implicit stream lifecycle:** Streams are named by `uint64` IDs (`0` included) and spring into existence on their first `Append`, `AppendAsync`, `Install`, or `Seal`. `Streams()` returns the sorted ascending list of all non-tombstoned stream IDs holding any live state.
- **Entry indices and atomic rewinds:** Entries within a batch must carry contiguous ascending `Index` values in `[1, math.MaxUint64)`, starting at `i <= Last(stream) + 1`, and must carry at least one entry above the stream's floor (`entries[len(entries)-1].Index > floor`, or the append is rejected upfront with a validation error). Appending at `i <= Last(stream)` atomically rewinds the stream from `i` onward — displaced entries above `i - 1` are never served again, even across restarts.
- **State cells and durability classes:** Each stream has one five-word register (`Cell{Words: [5]uint64{...}}`). Passing a non-nil `*Cell` to `Append` or `AppendAsync` persists the cell and entries together as one indivisible record:
  - **`Durable`:** Required whenever `len(entries) > 0` (and valid for cell-only writes). `Append` waits for flush coverage. `AppendAsync(stream, entries, cell)` is always durable (no `Class` parameter) and returns `(seq, done, nil)` after submission; its `done` channel reports the flush result (and `Close()` drains all accepted `AppendAsync` completions before returning).
  - **`Lazy` (`Append` only):** Permitted only for cell-only `Append(stream, nil, &cell, wal.Lazy)` writes. Rides in memory/page cache until the next durable flush or clean `Close()`. Across a crash, the recovered cell is the highest-revision surviving cell — at least the last acknowledged `Durable` cell write.

In durable mode, `DurableSeq() >= seq` confirms flush coverage for a `Durable` submission while the store is open and unpoisoned. A successful segment seal during rotation covers all writes in the old segment, including `Lazy` cells. If provisioning the next segment fails, use `done` for each submission's result: the failure poisons the store but cannot undo a completion that already succeeded.

### Concurrency, Same-Stream Serialization, and Slice Ownership

- **Different-stream concurrency:** Writes to different `stream` IDs are completely concurrent and automatically share flush waves and segment allocations.
- **Same-stream serialized write regions:** Writes to the *same* `stream` ID must be serialized by the caller over each operation's serialized region:
  - For `AppendAsync`, the serialized region covers only record submission and **ends when `AppendAsync` returns** `(seq, done, nil)`. You may immediately submit the next same-stream write while previous `done` channels await flush completion.
  - For `Append`, `SetFloor`, `Install`, `Seal`, and `Remove`, the serialized region spans the entire call.
  - Observed overlapping same-stream write regions panic immediately with `"wal: concurrent same-stream ..."` rather than risking silent log/index divergence.
- **Linearizable concurrent reads:** All ten read methods (`First`, `Last`, `Epoch`, `Entries`, `CellOf`, `FloorMeta`, `Sealed`, `Streams`, `ScanLive`, `ReclaimBlockers`) are safe to call concurrently with writes on the same stream and on other streams — including calling `Append`, `AppendAsync`, `SetFloor`, `Install`, `Seal`, or `Remove` directly inside a `ScanLive` callback (subject to same-stream serialization and `Close` rules; pinned segments defer physical reclamation and retry automatically as pins drain).
- **Caller-owned buffers (safe to reuse or mutate):**
  - Callers may reuse or overwrite `Entry.Payload` and `meta` slices passed into `Append`, `AppendAsync`, `SetFloor`, or `Install` as soon as the call returns.
  - `Entry.Payload` slices returned by `Entries` and `ScanLive` (as well as each `[]Entry` batch passed to `ScanLive`'s callback and `meta` returned by `FloorMeta`) are freshly detached copies owned by the caller — retaining or mutating them never corrupts internal caches or future reads.

### Compaction, Snapshot Installation, Fencing, and Removal

- **`SetFloor(stream, index, meta)`:** Raises the stream's compaction floor to `index` (`floor < index <= last`), retaining the epoch of the entry at `index` (so `Epoch(stream, floor)` stays defined) and storing `meta` verbatim for `FloorMeta(stream)`. Triggers prefix segment reclamation automatically.
- **`Install(stream, index, epoch, meta)`:** Atomically raises `floor` to `index` (`1 <= index < math.MaxUint64`, legal past `last`) with the caller-supplied `epoch` and `meta`, leaving any entries strictly above `index` and the stream's `Cell` untouched. Ideal for consensus snapshot installation.
- **`Seal(stream)`:** Durably fences a stream so all subsequent `Append`, `AppendAsync`, and `Install` calls return `ErrSealed` across restarts until `Remove(stream)` retires it. Sealing is idempotent and works preemptively on never-written stream IDs, while reads and `SetFloor` remain legal on sealed streams.
- **`Remove(stream)`:** Writes a durable tombstone record, resets `stream` to the never-written state (`First == 1`, `Last == 0`, no cell, no floor metadata, unsealed), and triggers segment reclamation. Recreating `stream` follows the same starting-index rule as a never-written stream (entry `1` first, or a higher index after establishing a floor with `Install`).
- **`ReclaimBlockers(dst)`:** Returns `(streams, len(sealed), nil)` naming the sorted stream IDs whose uncompacted entries in the oldest sealed segment exceed their current floor — enabling multi-shard storage engines to flush only the specific shards holding back disk reclamation.

### Sync Modes and Configuration (`Options`)

Zero-value `Options{}` chooses production-safe defaults (`64 MiB` segments, appender-led wave sync, 4-segment recycle pool, `16 MiB` hot entry cache, full media durability):

| Field | Default (`0` / `false`) | Purpose |
|---|---|---|
| `SegmentSize` | `0` (`DefaultSegmentSize` = `64 MiB` on create; inherited on reopen) | Immutable store segment size (`>= MinSegmentSize` = `256 B`). A non-zero value mismatching an existing store returns `ErrSegmentSizeMismatch` without mutating files. Maximum framed record length is `min(SegmentSize - 80, 12 + math.MaxUint32)`. |
| `Pipe` | `false` (wave mode) | Both modes let record writes overlap a flush wave. Set `true` to have a dedicated flusher goroutine lead successive waves instead of handing off leadership between waiters. |
| `SyncWindow` | `0` (adaptive `FlushEMA/3` in `[100µs, 2ms]`) | Batching window when `Pipe` is `true`. Set `> 0` for a fixed window ceiling or `< 0` for eager back-to-back flushing with no batching delay. Ignored when `Pipe` is `false`. |
| `Prewarm` | `false` | Pre-allocates and zero-fills one `.spare` segment in the background during growth phases before the recycle pool fills. |
| `PoolDepth` | `4` | Maximum reclaimed `.pool` segments retained on disk for zero-erasure reuse (`< 0` disables pooling and trims existing `.pool` files on `Open`). |
| `CacheBytes` | `16 MiB` | Hard store-wide retained-capacity budget for the hot-tail entry cache across streams, counting full payload slabs, ring backing slices, reusable idle containers, and cache bookkeeping (`< 0` disables caching so every `Entries` read chain-verifies from segment files). |
| `ScrubEvery` | `0` (disabled) | Optional background `Store.Scrub` interval (e.g. `time.Hour`). `Store.Scrub(ctx)` remains callable on demand regardless. |
| `EncryptionKey` | `nil` (unencrypted) | Optional 32-byte key enabling store-level C2SP `XAES-256-GCM` encryption-at-rest (copied at `Open`). Any non-empty length other than 32 returns `ErrInvalidKey`. |
| `NoFullFsync` | `false` (`F_FULLFSYNC` on Darwin) | On Darwin (`macOS` / `iOS`), opts down from drive-cache-flushing `F_FULLFSYNC` to plain POSIX `fsync`. No-op on Linux, FreeBSD, and Windows. |
| `UnsafeNoFsync` | `false` | Elides all segment and directory device flushes before the `FS` seam (leaving `Flushes` at zero, unlike `NoSyncFS` which elides flushes inside the `FS` wrapper). Makes **no crash durability guarantee** — for ephemeral tests and CPU-ceiling benchmarks only. |
| `FS` | `OSFS()` | Custom or sandboxed filesystem seam (such as `ConfinedFS(jailRoot, wal.OSFS())` beneath an existing durable `jailRoot`). |

### Encryption-at-Rest

Pass a 32-byte key in `Options.EncryptionKey` to encrypt all record payloads at rest with C2SP `XAES-256-GCM`:

```go
import "crypto/rand"

key := make([]byte, 32)
if _, err := rand.Read(key); err != nil {
	log.Fatal(err)
}
st, err := wal.Open(ctx, dir, wal.Options{EncryptionKey: key})
```

Opening an encrypted store without a key, opening an unencrypted store with a key, passing a non-32-byte slice, or supplying the wrong key returns `ErrInvalidKey` (never `ErrCorrupt`). Cipher subkeys are zeroed on `Close()`.

### Integrity Scrubbing and the Poison Latch

- **`Store.Scrub(ctx)`:** Re-verifies every sealed in-service segment against the full open-time judgment (header, encryption identity, XXH3 chain, AEAD/payload parse, and exact two-way seal stamp) *and* verifies the active segment's snapshotted written prefix `[0, activeEnd)`.
  - Returns `(rep, nil)` only when zero findings and zero read errors were recorded.
  - Whenever `len(rep.Findings) > 0 || len(rep.Errors) > 0`, `Scrub` returns a non-nil error (wrapping `ErrCorrupt` whenever `len(rep.Findings) > 0`).
  - A finding against the active segment or a sealed segment that still durably backs live state (entries above floor, active metadata pins, or superseding state not yet covered by `DurableSeq()`) **latches/poisons** the store immediately (`Dead: false`). A finding against a sealed segment whose superseding state is already flush-covered reports `Dead: true` and returns an error wrapping `ErrCorrupt` *without* poisoning the live store.
- **The sticky poison latch (`Store.Poisoned()`, `Metrics().PoisonCause`) and post-commit cleanup telemetry (`Metrics().ReclaimFailures`, `ReclaimErrorActive`, `LastReclaimError`):** If an append-path write, preallocation, pool-activation rename, or segment/directory flush fails (or `Scrub` refutes a load-bearing segment), the store latches permanently and fails all subsequent reads and writes with the original fault error. Close and reopen the directory to replay the authoritative on-disk state. By contrast, a failed post-commit rename of an obsolete segment into `.pool` or unlink of an obsolete segment never fails a committed `SetFloor`, `Install`, or `Remove` and never latches poison; monitor `Metrics().ReclaimErrorActive`, `ReclaimFailures`, and `LastReclaimError` to observe and alert on transient space-recovery failures.

### Error Handling

Match sentinel errors with `errors.Is`:

| Error | Meaning & Action |
|---|---|
| `ErrCompacted` | Read `lo <= floor` on `Entries` or `index < floor` on `Epoch`, or floor-raising write `index <= floor` on `SetFloor` or `Install`. Does not poison. |
| `ErrUnavailable` | Read `Entries` on an empty stream (`last == floor`), or read past `last` (`hi > last + 1` on `Entries`, `index > last` on `Epoch`). Does not poison. |
| `ErrSealed` | `Append`, `AppendAsync`, or `Install` attempted on a stream fenced by `Seal`. Does not poison. |
| `ErrRecordTooLarge` | Framed record byte length exceeds `min(SegmentSize - 80, 12 + math.MaxUint32)`. Rejected upfront before any state mutation or rotation. Does not poison. |
| `ErrSegmentSizeMismatch` | Non-zero `Options.SegmentSize` disagrees with a valid surviving store's persisted segment size on `Open` or `Inspect`. Rejected before any file mutation. |
| `ErrSequenceExhausted` | Provisioning or rotating to a new segment would exceed the 16-digit segment sequence limit (`9999999999999999`). Does not poison or mutate the active segment. |
| `ErrInvalidKey` | Non-32-byte `Options.EncryptionKey`, encrypted/unencrypted mode mismatch, or wrong key on `Open` / `Inspect`. Never wraps `ErrCorrupt`. |
| `ErrCorrupt` | Structural on-disk corruption (header/version/segment-size violation, AEAD authentication failure, invalid payload, non-final seal-point mismatch, provider hole, or non-canonical `.seg`/`.pool` filename) on `Open`, `Inspect`, cold `Entries`/`Epoch`, `ScanLive`, or `Scrub`. Cold-read and dead-segment `Scrub` findings do not poison, while load-bearing `Scrub` findings poison. |
| `ErrLocked` | Another `Store` handle already holds the directory's exclusive advisory lock. |
| `ErrClosed` | Operational read, write, `Scrub`, or concurrent straddling write wait on a `Store` after `Close()` has begun. |

## Architecture, Specifications, and Testing

- **Design rationale & tradeoffs:** [`docs/architecture.md`](docs/architecture.md) explains `wal`'s core architectural choices and why alternatives were rejected.
- **Formal specification:** [`docs/specs/wal.md`](docs/specs/wal.md) defines the wire format, crash durability model, and engine invariants.

Run the standard test suite with stock Go:

```sh
go vet ./...
go test -count=1 ./...
go test -race -timeout 25m -count=1 ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for cross-OS verification, fuzzing, and optional deterministic simulation (`//go:build dst`) details, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
