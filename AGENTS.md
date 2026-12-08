# `wal` Agent Guide

## 1. Package Architecture (Single-Package Leaf Module)

- **`wal`** (root `github.com/greatliontech/wal`): Consumer-agnostic shared multi-stream segment-based write-ahead log (`Store`, `Open`, `Options`, `Entry`, `Cell`, `Class`), sparse-sampled provider-range index + FIFO ring tail cache (`index.go`, `cache.go`), preallocated/recycled segment chain + wave/pipelined flush barriers (`segment.go`), sealed-segment integrity scrub (`scrub.go`), optional store-level C2SP `XAES-256-GCM` encryption-at-rest (`xaes.go`), and closed-set filesystem seam (`FS`, `File`, `OSFS`, `ConfinedFS`, `NoSyncFS` in `fs.go`).
- Runtime dependencies: Go standard library, `github.com/greatliontech/xaes`, `golang.org/x/sys/{unix,windows}`, and `github.com/zeebo/xxh3` (`pgregory.net/rapid` in tests).

## 2. Contracts & Issue Queues

- **Authoritative spec:** `docs/specs/wal.md` (bound in `.stipulator/bindings/wal.textproto`).
- **Tracked deferrals:** `docs/issues/README.md`.

## 3. Toolchains, Exhaustive Testing, & Verification Commands

Always `unset ANTIGRAVITY_SOURCE_METADATA` before invoking `~/.local/bin/mlock` so `gofresh`, `stipulator`, and `pew` build-environment digests remain stable. Redirect critical command output to a scratch file and inspect it afterward rather than piping through lossy filters.

- **Exhaustive case-matrix testing (cases, never mere LOC):** Cover combinatorial feature interactions, degenerate/boundary inputs, failure/fencing modes, and independent reference oracles using the appropriate mechanism per surface: `rapid` model-oracle conformance and property tests (`conformance_test.go`, `cache_test.go`, `crypto_test.go`), `Fuzz*` targets for record/frame codecs (`fuzz_test.go`), table-driven matrices for validation and size/bound edges, and `-tags dst` simulation + Level-2 DPOR `ExploreWith` (`dst_bubble_test.go`, `dst_explore_test.go`) for crash tears, disk faults, and concurrent reader/writer/close/reclaim schedules.

### Stock Go (`/usr/bin/go`) & Deterministic Simulation (`go1.27.4-dst.17` at `~/.local/bin/go`)

```bash
# Vet both build selections (!dst and -tags dst)
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="/usr/bin:$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run go vet ./...
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run go vet -tags dst ./...

# Race-enabled unit, property, conformance, and fuzz-seed suites (stock Go)
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="/usr/bin:$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run go test -race -count=1 ./...

# Deterministic simulation (-tags dst) and Level-2 DPOR exploration (-tags dst -race)
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run go test -tags dst -timeout 30m -count=1 ./...
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run go test -tags dst -race -timeout 30m -count=1 -run '^TestDSTExplore' .

# Static binding/pin check (<1s) vs full witness verification under dst-race
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run ~/.local/bin/stipulator verify --no-test
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run ~/.local/bin/stipulator check
```

### Mutation Probes (`gomutant`)

```bash
# Stock build selection (uses stock /usr/bin/go)
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="/usr/bin:$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run ~/.local/bin/gomutant ephemeral --test-pkg . --run <TestName> --batch - < edits.json

# DST-tagged selection (uses ~/.local/bin/go)
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run ~/.local/bin/gomutant ephemeral --tag dst --test-pkg . --run <TestName> --batch - < edits.json
```

### Benchmarks (`pew` under stock `/usr/bin/go`)

- Every new or reshaped benchmark arm must be audited ephemerally with `go tool pprof` (`-top` and `-list` over scratch `-cpuprofile` and `-memprofile` captures outside the repo) for **both** subject attribution (confirming the timed loop measures engine work, never harness setup/teardown) **and** engine hotspots (tightening avoidable heap allocations, copies, lock contention, or inner-loop bottlenecks before locking baselines).
- `benchmarks/`, `.gomutant/`, and `vouches` are gitignored and never committed to keep the Go module archive small and clean. Run **zero other commands** on the machine while `pew` executes locally:

```bash
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="/usr/bin:$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local ~/.local/bin/mlock run ~/.local/bin/pew status ./...
unset ANTIGRAVITY_SOURCE_METADATA && env PATH="/usr/bin:$HOME/.local/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=local MLOCK_QUIET_MAX=2h ~/.local/bin/mlock quiet "<reason>" ~/.local/bin/pew run ./...
```

## 4. Standing Vouches & Test Hygiene

- **`.stipulator/policy.textproto` dynamic-state vouches** (mirrored locally in gitignored `vouches` and `benchmarks/vouches` when running local `gomutant` or `pew`):
  - `github.com/zeebo/xxh3:key`: fixed `xxh3` secret constants.
  - `golang.org/x/sys/unix:mapper`: `Mmap`/`Munmap`/`Mremap` mapping registry (unreferenced across `wal`, which invokes only `Fallocate`, `Fdatasync`, `Fsync`, `Flock`, `Pwritev`, `FcntlInt`, `FcntlFstore`, and `Fadvise`).
  - `pgregory.net/rapid` post-init generator/lookup singletons and deterministic memo caches (`anyRuneGen`, `anyRuneGenNoNL`, `charClassGens`, `compiledRegexps`, `defaultRunes`, `defaultTables`, `expandedTables`, `regexpNames`, `visBitSetColor`, `visBitUnsetColor`, `visTmpl`).
