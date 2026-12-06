# Early design: native-live local publication

Baseline `46cf61e2b6ac4a78dfba9d61b929959e232ec65f`. Read-only call-order, custody and failure-contract review before the proposed implementation. No shared edit, delegation, test/probe/provider/daemon/network/privileged execution, caching or optimization was performed. Source hashes below are pinned Git blobs, unaffected by later work. This is not implementation acceptance, native qualification or a claim that the performance change will fit180s.

No inherent blocker was found to removing duplicate resource HTTP snapshots **only around local file publication**, under the contract below. Local publication must remain a durability operation, not an alternative native authorization check. Full current and every existing full native gate/body/call order remain intact. Allocation/start/export paths, all request/stream/fixture deadlines, mode/failure/cleanup rules and legacy bytes remain unchanged.

## New failed-run facts

The two supplied AMD64 split logs show third-command124 failure at180.05s and180.00s with fixture_deadline_exceeded=true. Job143430284565 has17 published records, phase running, pending exec-create, tail exec-create-begin. Job143430315557 has20 records, pending empty, tail exec-terminal-ack. Both controller results fail. The latter is an important preserved counterexample: a durable visible terminal record is not usable command success when later validation/deadline fails. Do not remove or reinterpret that later full check to turn it into a pass. Context expiry is directly reported at diagnostic time; the logs still do not measure individual validation/IO cost or identify every initial failing condition. ARM64 passes are parent-reported and were not independently reviewed here.

## Minimum safe contract

1. Add a separate private local-publication guard/path with an exact whitelist: exec-create-begin, exec-create-ack, exec-start-begin, exec-terminal-ack, pause-begin, pause-ack, unpause-begin, unpause-ack. No suffix matching, generic ACK shortcut or automatic eligibility from a locator pointer. Keep existing full publisher for intent/marker/volume/container/start and the existing native-start ACK path. Export keeps its full guards and is not a local-publication event.
2. The local pre/post guard must freshly reject closed/failed/canceled/lifetime-expired controllers, closed/poisoned/recovered/invalid journals and capacity refusal; require immutable journaled provider mode, exact independent intent binding, full current prefix validation and the existing fail/poison behavior on invalid custody. Use the real append helper with unchanged exclusive create, private/native checks, exact write, file sync/close, directory sync and complete-prefix replay. Never cache a successful binding, prefix or held check or introduce a fast append.
3. Require the original in-process native session established at successful native start, not a reopened/recaptured substitute. It must match selected API/service, known canonical CID and derived workspace/TX, remain nonclosed, and pass fresh session.held. Require native-start Parent/locator metadata bound to that same intent/CID/original identity and Parent association. A legacy/retrospective or loaded history cannot manufacture eligibility from serialized fields. Validate the full fresh service/boot/profile binding before and after local append, retaining protected-tool/socket/peer checks. The local guard itself must never reacquire a session, choose an endpoint, adopt a resource or infer current authority from stored metadata.
4. Keep the controller mutex/ownership through guard, append, neighboring checks and dispatch/return. Any local guard/publication/postcheck failure permanently fails/closes the forward controller, withholds usable results/export and sends no replacement, compensation or cleanup request. Complete bytes surviving failure remain inert recorded claims; reopening cannot advance or clean up. Mode does not change when journal/session pointers are closed/nil.

## Required neighboring full checks

| Local event | Full native boundary that must remain |
| --- | --- |
| exec-create-begin | Existing full original-session preconditions, then full post-publication native validation before create POST. |
| exec-create-ack | Exact request-bound created ID/CID/config receipt/inspect and full native before ACK; immediately following start gate performs full native before any next begin/request. No intermediate ID/result/eligibility escapes. |
| exec-start-begin | Full native before publication and again afterward, before upgraded req.Write can submit bytes. |
| exec-terminal-ack | Full framing/EOF/joined pumps/exact terminal inspect and full native before ACK; existing outer full native after ACK before any accepted0–124 result returns. Refused125–255 still closes/withholds and cannot continue. |
| pause/unpause begin | Full expected old-phase native before and after publication, before exact known-CID POST. |
| pause/unpause ACK | Error-free reply and full new-phase native before ACK; full new-phase native after publication before success. |

Keep g.current's full API/schema behavior and g.native's full body and call sites unchanged. In particular, exec-create ACK's immediate next full start gate is what makes omission of duplicated post-publication HTTP reads safe; splitting out a public create-only step or returning its ID would require a new contract. Terminal/pause/unpause success may never return directly from the local append. Current/held alone does not attest freezer/resource/static-API state; the full neighboring native gates remain essential.

An API policy change during local append must be caught before any subsequent request or usable result by those full gates. The original full publisher could also write a complete ACK before its final check failed; neither old nor proposed behavior makes a complete record proof of successful return or stable current state. This optimization grants no action barrier or deletion authority.

## Counterexamples and required evidence

- Reject local publication before first native custody, in recovered/retrospective/legacy mode, after original session closure, with mismatched Parent/locator/CID/workspace/service/boot, at invalid journal prefix, or for marker/allocation/start/remove/absence/done/export kinds. A nonnil locator or reacquired matching PID is insufficient.
- Do not remove a full post-begin/native gate: parent/cgroup/freezer/API-policy changes during fsync could otherwise precede an unqualified request. Do not remove post-ACK checks: the20-record AMD64 failure must remain failure with zero usable result. Do not release the owner lock or add a cached boolean token between checks and action.
- Before qualification, compare g.current/g.native bodies and all existing native call-site ordering against the pinned baseline; only the explicitly selected publication call paths should differ. Preserve canonical/golden/budget/lease/poison and no-fallback regressions on six targets.
- Exercise each of the eight event kinds with real controlled native begin/ACK write/short-write/sync/close/directory/prefix/local-pre/local-post failures. At failed begin show zero mutation bytes; at failed ACK show no next request, result, export or controller cleanup. Distinguish complete failed-return records from successful return. Preserve pending state and the fixed forward_pending profile-retention barrier.
- Inject actual owned-resource faults at publication boundaries: original task exit, Parent/cgroup/mount identity or mode change, service/epoch failure, and requested frozen/running phase change. The unchanged neighboring full gate must refuse before dispatch or usable return. Where native mutation of an immutable API field is unavailable, separate exact expected-policy/wire model controls from actual native fault proof; do not relabel mocks as runtime acceptance.
- Repeat the successful source-free Linux amd64+arm64 sequence with exact durable-prefix/request/reply/terminal order, original session, selected frozen export and independently labelled normal administrator teardown. Test terminal0/1/124 and separate permanently refused125/127 flows, cancellation/close, lost/delayed replies, incomplete streams, and process death around durable begin/ACK. Reopened provider histories still make zero forward/cleanup requests.

Keep180s fixture/210s driver and all production request bounds. Measure actual timings and qualification traces after implementing; static call counts alone cannot promise speed or exclude another blocker. A smaller optional rollout could limit the first local path to the four begin events, all with immediate full post-publication native checks, before qualifying the ACK cases. No alternative that caches identity, skips full native authorization, widens headers/schema or extends limits is recommended.

## Exact baseline source hashes (SHA-256)

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c  internal/guard/podman_provider.go
3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4  internal/guard/podman_exec.go
23d201043064a2389cf4012204196c666f3c476f3cf81f5c8cd98156a19465cd  internal/guard/podman_operations.go
a649cb165d4f95f3423d6013198d0cc8483f8b4075a685de30aa57326fb4ad71  internal/guard/podman_archive.go
bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4  internal/guard/podman_journal_model.go
7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64  internal/guard/podman_journal_store.go
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5  internal/guard/kernel_session.go
aae3a97ae1bdfb93575c510f179dd7113dc8cdb217acc7f8a8c1d44a5a4533c1  internal/guard/kernel.go
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b  internal/guard/podman_service.go
```

Preserved failed-run evidence:

```text
1e270c8b7302244005d42703b870bed3a93d4271d4c312347417b168686c0271  /workspace/scratch/anv-forward-split-fail-143430284565.log
ccbcede6b65972691184ebea80ad3949ac1fd518b3064ed0d2f6ec02457c351b  /workspace/scratch/anv-forward-split-fail-143430315557.log
c866ae6e0c17500b99c4eabc2eaca6e1234c047dce9107a0456283f758ab8c87  /workspace/scratch/anv-native-publication-design-failure-summary.json
```

Manifest: `/workspace/scratch/anv-native-publication-design-review-46cf61e-hashes.json`. Implementation, real fault/order qualification, barriers/recovery/public Work and every full-product gate remain separate pending work.
