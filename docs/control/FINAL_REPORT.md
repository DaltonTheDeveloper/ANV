# Current ANV product report

**Full cross-platform v0.1: BLOCKED. Paused at the owner's request. All 80 mandatory aggregate gates remain pending.** Resume from the [exact checkpoint](PAUSE_CHECKPOINT.md) on `feat/anv-v0.1-verification` and draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2). No merge or publication is authorized.

## Developer outcomes

| Outcome | Observed result | Remaining limit |
| --- | --- | --- |
| Native CLI, import preparation and terminal controls | All six Linux/macOS/Windows AMD64/ARM64 component jobs and assembly pass at `a734844` | Full native, backend and application workflow requirements are not all covered |
| Mac development package | Both architectures pass install, formula test, normal uninstall and untap with strict private groups/no-sudo/network/IPC/retention/cleanup checks | Final source-matched release packages remain required |
| Reusable Linux worker installation | Actual AMD64 `8824fc5` and ARM64 `ef2668c` install → ordinary-owner pinned profile → remote-check pass | Installed service/state intentionally retained; no retirement, recovery, VM or no-share claim |
| Pinned SSH worker readiness and retirement | Actual `8824fc5` readiness and exact owned listener/account/config retirement pass | Earlier shell-warning cause remains unproven; no authenticated coding result |
| Actual Codex interactive UI | Actual `059818e` startup, whole-stream production filter, Ctrl-C exit, EOF/join, owner restoration and guard cleanup pass | Network-none and empty-auth control only |
| Authenticated application edit/test | Finite and saved interactive owner pipelines implemented, including manual patch review and fresh isolated retest | No model request yet; designated Actions test credential empty at latest actual real-mode attempt |
| Dependency install/test in same image | Optional public integrity-pinned npm cache/Node tooling implemented; scripts disabled by default with explicit guest-only opt-in | Three actual guarded install/test/script-opt-in/cache-miss controls PASS on each native AMD64/ARM64 host at `93e985a`; narrow flat registry locks, not all ecosystems |
| Wider Podman workflow | Targeted AMD64 legacy and ARM64 remote-signed followup passes at `652cae1`; full automatic finite workflow passes at `663f2c5` | Earlier failure cause remains unproven; a new ARM64 signed-hangup PTY failure at663 is under diagnosis; no full-profile aggregate qualification |

## What blocked progress

Latest real-mode [run 47342246717](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47342246717) at `4f3906a` passes policy, immutable Codex image, pinned SSH capability and guarded interactive-tool controls. Credential staging receives an empty `ANV_TEST_OPENAI_API_KEY` binding and reports `BLOCKED_LIMITED_TEST_ACCOUNT_MISSING`. No provider/model request occurs. Do not repeat that lookup without a provisioning change or use alternate credentials.

Earlier failures were concrete: macOS supplementary-group/package fixture handling, unsupported SDK keyboard setup, SSH entry execution prerequisites, and systemctl no-match inventory handling. Their targeted fixes preserve security predicates; actual scoped results are linked below. A later SSH pass does not establish the cause of the earlier rejected shell-warning prefix. Earlier owner-reported usage-policy notices have no established technical cause in repository evidence.

Node acceptance review caught and fixed misleading exit-status matching, incorrect create/delete plan operands, and an unbounded read in the host cache duplicate-content path before native use. These are implementation corrections, not hardware or permissions blockers.

## Remaining work and external prerequisites

Implementation and qualification remain: authenticated finite/interactive coding; native owner-to-worker workflows; shared VM/no-share/WSL2 deployment; safe active cancellation and crash/daemon recovery; broader dependencies, Claude/generic agents and required backend/profile coverage; separately approved portable trusted-application delivery; final packages, reproducibility, attack matrix and independent review. Read-only recovery identity work is not a destructive recovery adapter or daemon retirement barrier. No scope is waived.

External prerequisites are a usable spending-limited binding for the owner-designated Actions secret and appropriate actual VM/WSL2 runner configurations. The owner deferred runner/account setup choices. Empty binding or denied inventory does not establish where a secret is stored or whether hardware exists. There is no defensible full-product completion date yet.

Prioritize complete developer scenarios. Inspect each new failure once, correct its affected path and reuse unaffected evidence. Do not repeatedly unpack historical artifacts or count component passes as finished aggregate gates.

[Handoff](../../HANDOFF.md) · [review brief](PROGRESS_AUDIT.md) · [80-gate contract](../../harness/COMPLETION_CONTRACT.json) · [release gate](../../RELEASE_GATE.json) · [installation/native-owner results](../../harness/evidence/208-installed-worker-and-native-owner-setup.md) · [interactive implementation and ARM64 result](../../harness/evidence/209-ordinary-owner-interactive-implementation.md). Exact earlier history remains in Git, evidence and [the archived report](FINAL_REPORT_HISTORY_THROUGH_202.md); old subset readiness statements do not describe current full-product readiness.

Latest scoped dependency results: [AMD64](../../harness/evidence/211-node-amd64-result.json), [ARM64](../../harness/evidence/211-node-arm64-result.json), [exact combined scope](../../harness/evidence/211-node-native-results.md). No authenticated agent/model, VM/no-share, general recovery or aggregate gate is qualified by these controls.

The coherent guarded trusted-application owner/admin/worker workflow is implemented and independently reviewed. Its first actual AMD64 run at `663f2c5` built both public images and completed sixteen setup commands, then refused at selected-A execution with owner exit 1 and only the generic error. No Ready, value delivery, application launch or cleanup is established. Bounded failure-only diagnostics are independently reviewed for the next targeted run; no cause or product fix is yet established. [Current failure, correction and limits](../../harness/evidence/215-application-failure-diagnostics.md) · [implementation](../../harness/evidence/214-guarded-trusted-application.md) · [usable instructions](../TRUSTED_APPLICATIONS.md). Corrected read-only process controls pass on both native Linux architectures; targeted Podman followup passes without establishing the historical cause. A separate new ARM64 Podman PTY signed-hangup failure is under diagnosis. Full recovery, VM/owner/profile matrix and all80 aggregate gates remain pending.
