# Phase 182 bounded security review

Scope: read-only static review of `harness/homebrew_package.py`, SHA256 `07056f13c26d5a0eb5df5610f2dddc561c14f41d34f502a60b5626e746c52bb9`, against the phase-181 driver and the proposed fixture-only Homebrew Unix IPC exception. The early design report remains `/scratch/anv182-brew-early-review.md`. No product files were edited. No tests, macOS sandbox, Homebrew, network, install, daemon or privileged operations were executed by this reviewer.

## Verdict

No confirmed security blocker in the scoped exception. It retains `deny network*`, adds only the parameterized private-temporary-directory subpath rule, supplies the canonical parameter separately to every wrapped command, and rechecks directory identity, owner and restrictive mode. The existing isolated environment, tool/source/custody checks and owned install/uninstall rules remain. This is administrative package-fixture policy; it does not qualify ANV macOS agent isolation. Actual macOS behavior is pending.

## Findings and limits

**F1 — Low, native fixture portability:** lines 79–84 and 191–200 derive Unix socket paths from the platform default temporary directory without bounding their encoded pathname length. Darwin AF_UNIX paths have a short fixed limit; a long canonical `/private/var/folders/...` prefix plus `anv-brew-fixture-.../tmp/inside-control.sock` or the alias path can exceed it. The positive then fails before policy qualification. This is a source-derived potential failure, not a macOS reproduction, sandbox bypass or diagnosis of the historical EPERM. Use a short fresh owner-private base/control names, or reject unsupported lengths before controls; retain canonical identity checks.

**Coverage limitation:** the outside IPC program attempts `bind` before `connect`. Expected EPERM/EACCES therefore proves outside bind refusal and absence of a socket, but does not separately establish outside connect denial to an already-listening socket. Describe that evidence accurately; a separate own-listener control would be needed for an independent outbound-connect claim. No such bypass is demonstrated here.

## Static control assessment

The IPv4 and IPv6 clients require unsandboxed HTTP success, sandbox startup success, sandbox-specific EPERM/EACCES exit 77 and no additional handler request. Errors other than those permission failures refuse. The private Unix positive performs bind/connect/accept and exchanges a fixed payload. Outside direct, prefix-sibling, `..` and symlink-alias paths use the same program with unsandboxed positives, exact permission refusal and no stale path; the owned alias is checked before unlink. All controls precede Homebrew installation. No global Unix/network fallback or existing host socket is selected.

These are source properties, not runtime results. Native two-architecture macOS positive/negative controls, Homebrew install/test/uninstall, unchanged baseline and exact failure retention remain required before any package-fixture qualification. Prior phase-181 findings and fixes remain historical and are not relabeled as newly tested.
