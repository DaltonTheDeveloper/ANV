# Release status: BLOCKED

MIT foundation, strict dotenv parser, encrypted private vault import, inert
.anv output, names-only list/doctor, and an initial real Linux offline Docker
guard matrix are implemented. Synthetic data only was used.

`make verify` and `make verify-isolation` pass locally with the verified Go
1.27.4 toolchain. See harness/evidence/003-vault.md and 004-linux-guard.md for
scope and failures corrected. CI is configured; no hosted CI result claimed.

Owner-only approval and secret-bearing trusted run,
independent review, full acceptance matrix and release artifacts remain pending.
Named online profiles and macOS guard are unverified experiments. The repository
is not ready for real credentials or release publication. Goal remains active.

Reviewed text staging and patch export now pass synthetic acceptance; see
harness/evidence/005-staging.md. No repository source mounts were added.
