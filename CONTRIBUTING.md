# Contributing to `wal`

Thank you for considering contributing to `wal`.

## Prerequisites

- Go `1.27` or newer (`wal` is pure Go and builds and tests with `CGO_ENABLED=0` — running `go test -race` requires `CGO_ENABLED=1` and a C compiler)
- A 64-bit platform on `linux`, `darwin`, `freebsd`, or `windows`

## Running Checks Locally

All standard tests and fuzz targets run with stock Go and require no external tools:

```sh
# Format check
gofmt -l .

# Vet across all supported OS/arch targets
for os in linux darwin freebsd windows; do
  for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go vet ./...
  done
done

# Unit, property, model-conformance, crash-schedule, and fuzz-seed tests
go test -count=1 ./...

# Race detector (requires CGO_ENABLED=1 and a C compiler)
go test -race -timeout 25m -count=1 ./...
```

For quick iteration during development, `go test -short -count=1 ./...` runs the fast subset, and individual fuzzers can be exercised with `go test -run='^$' -fuzz='^FuzzParsePayloadAndPeekAppend$' -fuzztime=10s .`.

## Architecture, Specifications, and Extended Verification

Architectural rationale lives in [`docs/architecture.md`](docs/architecture.md), and normative behavioral contracts, wire formats, and invariants live in [`docs/specs/wal.md`](docs/specs/wal.md).

In addition to stock Go checks, CI also runs:

- **Contract verification** via `stipulator` against `.stipulator/` bindings
- **Deterministic simulation and DPOR schedule exploration** (`//go:build dst`) under the `greatliontech/godst` toolchain

Contributors do not need `stipulator` or `godst` installed locally. Stock `go test` and `go vet` cover the full standard suite, and CI validates the extended gates on pull requests.

## Pull Requests

- Keep changes focused and well-tested. Bug fixes should include a regression test that fails before the fix.
- Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, `chore:`) so automated releases stay accurate.
- Keep `go.mod` and `go.sum` tidy (`go mod tidy`) and avoid introducing third-party dependencies without prior discussion.
- Keep all package-level sentinel errors (exported and unexported, including in tests) as immutable string-backed `const` error types rather than mutable package-level `var`s, and avoid writable package-level globals so CI's contract checks stay green.
