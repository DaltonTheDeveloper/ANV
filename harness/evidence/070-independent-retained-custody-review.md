# Bounded retained-custody implementation review

Baseline `ecb6c2254db27d8245b6bd59ecedfc079af1d301`. Scope: internal retained kernel sessions; native profile/graph/volumes/volume-parent metadata custody; existing kernel-check wrapper and lifetime closure; finite exec/frozen archive handoffs; container-only teardown extraction and associated component/managed/native test changes. No V2 journal, recovery format or public Work admission is implemented or approved by this review.

The reviewer created `/workspace/scratch/anv-custody-review-9q2l_88c` from a baseline archive, copied only the relevant working-tree files, and later refreshed the 13-file final scope below. A reviewer-only test was added solely in that isolated copy. Final snapshot hashes were compared with shared source and match. No shared files, commits or pushes were changed by the reviewer.

## Result and reported correction

**No remaining confirmed production correctness or boundary defect found within this bounded prerequisite.** One low-severity test-proof issue was reported and fixed: the repeated-close control initially did not assert that the OS reused the original pidfd number. Without observed reuse, that control could pass vacuously. The final test requires `int(other.Fd()) == fd` before the second close; this assertion and the subsequent still-open descriptor check passed in the independent final run.

## Reviewed behavior

- `holdKernel` preserves the prior exact live-CID, transaction/mount/volume, process/birth/pidfd/cgroup, namespace, resources/freezer and pre/post authenticated service checks. Parent capture occurs only after the first strict live measurement. The wrapper `kernelCheck` obtains and closes a session so its prior ephemeral API remains, with additional custody refusal rather than relaxed checks.
- A session retains the originally measured data FD, pidfd/proc/cgroup lifetime, independently captured parent custody, exact workspace/CID/identity values and selected API service digest. `held` checks retained native state and fresh path bindings; `check` requires a full fresh measurement tied to the original identity before accepting the result. Any observed held/fresh gate failure closes the session permanently; restoring expectations does not revive it.
- Ownership is transferred to the session before its final held gate. Earlier failures close locally owned data/lifetime descriptors; after transfer, the session closes them, including on failed construction. Nil/closed sessions refuse, and repeated session/parent/lifetime close calls are idempotent. The lifetime closed guard prevents a second raw close from touching an OS-reused fd. These objects currently have serialized internal use; this review does not establish a concurrent close/check API.
- Parent custody is distinct from the live tmpfs `_data` object. It holds root/graph/volumes/parent descriptors and exact device/inode/mode/UID/GID stamps, verifies held metadata, and compares against fresh no-follow root-relative opens. Linux `openat2` refuses symlinks, magic links, escaping and mount crossings; no fallback is supplied. Ancestors require root ownership without write authority for other users or special bits; the private named parent requires UID/GID65534, mode0700 and a directory type. The non-Linux capture stub refuses. Parent custody reads no selected-file contents and opens no `_data` handle.
- `execFinite` and `frozenFile` now keep one measured session through their respective operations and postchecks; frozen-file metadata uses the session's originally measured data handle. Existing finite input, stream/status, selected-path metadata and archive protocol rules were not broadened. Production still creates/closes a session per operation; a future common Work loop must explicitly retain one session across its whole admission/input/exec/export lifecycle.
- `removeContainer` extracts the existing exact acknowledged-CID removal block without changing its allocation barrier or narrow API options. `remove` still performs exact volume teardown afterward. The extraction enables a source-free fixture to observe real unmount while retaining only parent custody. It deliberately still refuses an already-absent CID and is not V2 recovery or known-CID deletion reconciliation.
- The managed fixture retains an original session across commands and running/frozen/export gates, uses a separate fault session for temporary parent-mode tampering and permanent refusal, then releases live data/process handles before container teardown. It retains parent custody across unmount, requires parent stamps unchanged and live-data identity retired, refuses an unmounted directory as live tmpfs, and finally refuses a removed parent. The driver requires all 11 exact checks/custody facts; native core separately requires the component PASS markers. The longer 180s fixture context/210s driver allowance changes no production per-request deadlines.

## Independent validation

Toolchain `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Final isolated command:

```sh
env GOTOOLCHAIN=local GOPROXY=off ANV_PODMAN_SERVICE_PROFILE= ANV_PODMAN_OPERATIONS_IMAGE= ANV_PODMAN_OPERATIONS_TRANSACTION= ANV_TEST_IMAGE= ANV_TEST_TRUSTED_IMAGE= /workspace/scratch/toolchain/go/bin/go test -race -count=1 ./internal/guard -run '^Test(ReviewCustody|RetainedCustody|NativeParent|PodmanLivePID|Kernel|PodmanOperation|PodmanDelayedCreate|PodmanImageAndWorkspace|PodmanExec|PodmanFrozen|FrozenNative)'
```

**PASS**, exit 0, 1.163s, including the final observed-reuse assertion. The preceding component run also passed before that assertion was strengthened; the final result is the operative verification. Tests cover pure role predicates, close/refusal, no-follow/escape and directory-replacement controls, self-pidfd closure, existing kernel/parser controls, exact operation/unknown-create rules and finite exec/native frozen-path regressions. A scratch-only service-digest mismatch test independently verifies permanent session closure, closing data/lifetime/parent ownership exactly once, and refusal after expectations are restored. It invokes no actual service.

Both changed Python drivers passed `ast.parse` without execution. Shared `git diff --check` exited 0. Tests used synthetic temporary files, own-process metadata/pidfd and in-memory protocol fixtures; no sudo, daemon, external network, service credentials or privilege changes were used. The opt-in actual managed lifecycle/mount test was inspected, not run. No actual mount/unmount, Podman runtime, native cross-platform or complete workload continuity proof is claimed here.

## Limits retained

Capture is deliberately after first strict live proof, when actual parent ownership is already65534. First-mount/pre-start custody windows remain unsupported; these descriptors/stamps are not a ready V2 persistent record format. A parent stamp alone is metadata, not independent service/volume ownership or deletion authority. The live data/mount/process handles cannot be serialized or resurrected after process death. Native inode identities are not portable backup authority.

Holding descriptors and checking fresh gates is not continuous attestation of every intervening mutable property. Actual native Linux amd64/arm64 mount-cycle and retained-session controls remain pending at review time. No public selector/common Work loop, V2 journal/recovery, service-loss reconciliation, VM/WSL2/rootless/PTY/online/auth or full-product acceptance is added by this result. All full-product gates retain their independently required scopes.

## Exact final SHA-256 hashes

```text
aae3a97ae1bdfb93575c510f179dd7113dc8cdb217acc7f8a8c1d44a5a4533c1  internal/guard/kernel.go
b04d2c94d188286d722600bac9884708bcbd48f9a21f7afbd5ed1d813174c85d  internal/guard/kernel_linux.go
72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5  internal/guard/kernel_session.go
0bb1cb0b56587ce6cd8e57ad9c04486f289ec35c00ebceba9f21e6455c16d4a9  internal/guard/kernel_session_test.go
55684eb5e802e6cdd9ca6404c63963936c0b83850756c2941154bfe5507bdc07  internal/guard/volume_parent_linux.go
de6f9b161d410700e2a163d1b91556f698b4773e44fc3f573550317947012a2f  internal/guard/volume_parent_linux_test.go
d34eb9638b09d0368e4adb0dcc27fe6c0597db059c242c1d52bc308e91e9d724  internal/guard/volume_parent_other.go
029d36fc3832607c80a870eb34de5d04f3f40fd2244bcec209a1a5f4d1ed0800  internal/guard/podman_exec.go
a171711e29c69ab638823fb96acc91a925a33e1d880e750e0c6e25f909139084  internal/guard/podman_archive.go
05b335bddb8cd154ec958ba5143ff0d1a7cab9c5d1c61cfedc54fe7002be340d  internal/guard/podman_operations.go
6810fd6c8c96d95850396cd3ab4d313b85081e0d70c199298d9e8d73d88c555d  internal/guard/podman_operations_acceptance_test.go
08c85a7b2aa83dcf4930167b0b4e4b9485ac63b6f2154d28b5c5617ae0f59e1c  harness/native_core.py
fe7e09de710158e45a53f057e2cea42cd023fc9fb2f80d8d21cdc6526adaec12  harness/podman_discovery.py
fc02ce2d766a4752ec64394397033f8f0f695f63ea3dbf248325fa6f34a33254  internal/guard/reviewer_custody_test.go (scratch only)
```
