# Enable public CI and `semrel` release workflows

Lands: user decision.

`.github/workflows/{ci,next,release}.yaml` are staged in-tree with their automatic `push`, `pull_request`, and `workflow_run` triggers commented out (`workflow_dispatch` only) while `greatliontech/wal` and `github.com/greatliontech/xaes` remain pre-publication so private pushes do not consume hosted Actions minutes or fail unauthenticated module fetches. To activate automated CI and `semrel` releases when transitioning to public visibility:

1. Publish `github.com/greatliontech/xaes` as a public repository with a tagged release including its Apache-2.0 `LICENSE` file, update `wal`'s `go.mod` to that licensed tag, publish `greatliontech/wal`, and confirm `greatliontech/actions` and `greatliontech/godst` releases are publicly accessible.
2. Enable GitHub Private Vulnerability Reporting on `greatliontech/wal` (matching `SECURITY.md`).
3. Grant `greatliontech/wal` access on the organization's releaser GitHub App installation and expose the `GLT_RELEASER_APP_ID` variable and `GLT_RELEASER_APP_KEY` secret to the repository.
4. Uncomment the `push` and `pull_request` triggers in `.github/workflows/ci.yaml` and `.github/workflows/next.yaml`, and replace the placeholder `workflow_dispatch` trigger in `.github/workflows/release.yaml` with its commented `workflow_run` block.

Benchmark and profile runs (`pew run`, `pew ab`) remain strictly local to dedicated benchmark hardware unless a self-hosted GitHub runner pinned to that machine is provisioned.
