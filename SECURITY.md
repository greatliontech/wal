# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `wal` — especially issues involving:

- Store-level `XAES-256-GCM` encryption-at-rest, key commitment, AAD domain separation, or nonce handling
- Untrusted or corrupted segment header or record frame parsing, bounds safety, or panics/crashes on malformed on-disk bytes
- `ConfinedFS` directory boundary confinement or path traversal checks

please report it privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's Security tab) rather than opening a public issue.

Please include:

- A clear description of the issue and its security impact
- Minimal reproduction steps, a Go test, or a fuzz corpus input
- Affected version / commit SHA, OS, and Go version

We will acknowledge receipt promptly, coordinate a fix and regression test, and credit reporters if desired once the fix is released.

## Supported Versions

During pre-`v1.0` development (`v0.x`), security fixes are applied to the `main` branch and released in the next `v0.x` tag.
