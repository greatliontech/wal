# Issues

Tracked follow-ups. Each carries a concrete `Lands:` trigger.

- **[public-ci-and-release-workflows](public-ci-and-release-workflows.md)** — `.github/workflows/{ci,next,release}.yaml` are staged with automatic triggers commented out (`workflow_dispatch` only) while `wal` and `xaes` remain pre-publication. Publish a licensed `xaes` tag, enable Private Vulnerability Reporting, grant releaser GitHub App + `GLT_RELEASER_APP_*` access, and enable automatic triggers (replace `workflow_dispatch` with `workflow_run` in `release.yaml`) on public publication. *Lands: user decision.*
- **[refresh-pew-baselines](refresh-pew-baselines.md)** — record clean-tree unpinned `pew` baselines across all benchmarks in local gitignored `benchmarks/` under stock `/usr/bin/go` and `mlock quiet` (deferred by explicit user decision). *Lands: user decision.*
