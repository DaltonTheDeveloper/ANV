# Bounded Mac-role and Codex-image-preflight review

Read-only review of the frozen four paths in the adjacent manifest, snapshotted under `/workspace/scratch/anv-security-next-workflow-ogyw1k76`. No native macOS/root/nft/daemon, provider/account or credential operations.

**Verdict:** no scoped blocker in these two changes. This does not qualify the real-agent functional acceptance driver, for which a separate unittest-oracle finding was sent to root/coding_acceptance.

Mac: only optional exact `_lpoperator`100 and `com.apple.sharepoint.group.1`701 are added, validated both directions only when observed. Absent701 is not required. Unknown, mismatched, duplicate, malformed and privileged groups still refuse; no wildcard or global/nested-group change. Kernel staff-only, sudo checks, driver and outer policy remain unchanged. These are acknowledged printing/sharing authorities within the explicit disposable-runner fixed trusted Homebrew fixture. Exact701 path/rights were not assessed; this grants no general host/agent isolation. Names are separately reported native observations from mac_fixture, not inferred from our mock test.

Image preflight: TestOnlineCodexImageNative fences native/root/immutable-image prerequisites before policy/backend work, reads a bounded canonical explicit public policy, creates fresh retained private runtime state, and calls the existing CheckOnlineChangesWithState under a four-minute context. Only generated public files and synthetic bootstrap auth are supplied; the reserved wrapper mode performs no real-provider-key read/model request. A success marker requires API-checked cleanup plus unchanged policy bytes/current context. No production API or unsupported fallback is added. Native success remains unrun.

Actual focused local checks: one optional-role test plus four separate Windows-data probe tests PASS5 in0.003s (the latter are not native Windows proof). The new Go image test explicitly SKIPs with native mode disabled; required mode under UID1000 returns nonzero with the exact root-precondition reason before policy/backend access. Logs are `python-controls.log`, `codex-preflight-default.log` and `codex-preflight-required-nonroot.log`. These are local negative/unit checks, not a native image positive. No full-suite replay.

Fresh native Mac post-drop/install behavior and actual root image TLS/tool/cleanup remain pending. Authenticated model edit/test and full-platform gates remain separate; no completed-product or release grant.
