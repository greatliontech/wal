# Record clean-tree `pew` baselines

Lands: user decision.

Record clean-tree unpinned `pew` statistical baselines (`pew run ./...` -> `29/29 valid`) across all Raft small-entry and OLAP batch/replay/scrub/introspection benchmarks in `benchmarks/` under stock `/usr/bin/go` (`GOTOOLCHAIN=local`) wrapped in `mlock quiet` when triggered by the user. Deferred by explicit user authorization while upstream and downstream `wal` / `tugboat` / `protodb` changes land.
