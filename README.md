# wal

A shared, multi-stream, segment-based write-ahead log for Go (`github.com/greatliontech/wal`).

One `Store` multiplexes independent `uint64`-identified record streams onto a single physical segment chain so concurrent writers share flush barriers (`fdatasync`), preallocated segment warming, and bounded segment-pool recycling:

- **Consensus replication (`tugboat`):** small-entry multi-group Raft logs with atomic 5-word `Cell` (`HardState` + `LeadEpoch`) commits, lazy commit-only advances, log compaction (`SetFloor`), snapshot installation (`Install`), and durable group fencing (`Seal`).
- **Analytical & columnar storage (`varve`):** multi-namespace / multi-shard durable batch commits (`Append` / `AppendAsync` + `DurableSeq`), lease-fencing and high-water `Cell` updates, linearizable concurrent tail catch-up (`Entries`, `First`, `Last`, `Epoch`), single-pass startup recovery (`ScanLive`), crash-safe orphan enumeration (`Streams`), and backpressure-guided Parquet-flush prefix reclamation (`SetFloor`, `ReclaimBlockers`).

Key guarantees:
- Chain-seeded `XXH3-64` framing rooted in monotonically increasing segment epochs (zero-erasure segment recycling and truncation-free torn-tail recovery via nonce-bearing adoption marks).
- Optional store-level C2SP `XAES-256-GCM` encryption-at-rest (`Options.EncryptionKey`) with header HMAC-SHA256 key commitments and domain-separated per-record AAD.
- Background and synchronous sealed-segment integrity scrubbing (`Store.Scrub`, `Options.ScrubEvery`) with load-bearing vs. dead-segment poison-latch discrimination.
- Per-stream single-writer serialization with linearizable concurrent multi-reader access across hot-tail cache and cold segment scans.

## Contracts

- Canonical specification: [`docs/specs/wal.md`](docs/specs/wal.md) (compiled and verified via `stipulator`).

## Deterministic simulation (`godst`)

`wal` runs unmodified inside `godst` (`go1.27.4-dst.17`, `-tags dst`, `CGO_ENABLED=0`), covering crash schedules (`CrashTear`), disk latency (`SlowDisk`), fault injection (`FailDisk`, `LimitDisk`, `CorruptFile`), and Level-2 DPOR schedule exploration (`ExploreWith`).

## Verification commands

```sh
go vet ./...
go test -race -count=1 ./...
go test -tags dst -race -count=1 ./...
stipulator check
```
