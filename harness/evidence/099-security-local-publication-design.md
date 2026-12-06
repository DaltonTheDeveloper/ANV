# Early review: live metadata publication bracket

Baseline `46cf61e2b6ac4a78dfba9d61b929959e232ec65f`. Bounded read-only design review before implementation. Current controller/current/native/publish, exec call graph, binding/session and journal contracts were inspected. No shared edits, delegation, implementation, tests, daemon, network or privileged execution. Hashes are exact baseline Git blobs; subsequent edits are outside this review.

The proposed closed helper can preserve the mandatory full predicates at provider request and successful result boundaries. No confirmed new boundary escape was identified in that design. It is **not identical sampling behavior**: removing duplicate API snapshots can stop detecting a transient API-only drift present solely during local publication and restored before the next full check. Describe this as removing redundant observations under the supported single-owner/held-session contract, not as mathematical equivalence of every previous refusal or continuous runtime enforcement. Preserve g.current/g.native and their actual semantic-boundary calls; no cached-success flag, deadline increase, unknown promotion or fallback is justified.

## Required narrow contract

1. Admit exactly exec-create-begin, exec-create-ack, exec-start-begin, exec-terminal-ack, pause-begin/ack and unpause-begin/ack. Reject every other kind before append. Allocation, container/start/native-start receipt, constructor/marker and all recovery/delete/absence/done paths retain their existing full checks or existing refusal. Do not choose a weaker path merely because a session pointer happens to be nonnil.
2. Before and after local publication, freshly check context/lifetime, not closed/failed/poisoned/recovered/blocked, immutable journaled/provider mode, current exact journal prefix/native root-marker-lease/file custody, and independently recomputed actual service/boot/profile/image/TX binding. Preserve observed-invalid-journal poisoning. Session.held must be called freshly on both sides, never replaced by a remembered success or raw identity comparison.
3. Require original live session and acknowledged native-start proof, with exact cross-links: session.api is the selected API; session.service equals the selected API/binding; session.id is the acknowledged journal/lifecycle CID; workspace/name/label/TX match independently derived work geometry; recorded locator Binding/CID/Init equals this original session/binding; recorded Parent matches held native Parent. No replacement/reacquisition, recapture, legacy proof promotion or loaded session. Existing held checks retain process birth/pidfd/cgroup and data/parent current correspondence; a closed/failed held object cannot be resurrected.
4. Preserve exclusive publication, event-specific bounds, exact write, file sync/close, directory sync, whole-prefix replay and native identities before in-memory promotion. Preserve the4-record exec reservation and five unusable future-cleanup slots. An execution receipt is allowed only on the existing create-ACK path and must match its current pending state; every other nonempty execution argument refuses. The narrow helper returns only successful metadata publication, not provider policy validation, native requested phase or result approval.
5. Serialize it under the existing controller mutex. Failure closes/cancels the controller and all owned IO/data/session handles, retains pending/partial evidence and issues no additional provider cleanup. Recovered, failed or unknown histories never resume or complete. Never fall back to full/legacy execution or cleanup after a local helper refuses.

## Full boundary checks that must remain

| Operation | Full checks surrounding actual request/result |
| --- | --- |
| exec-create | Existing full original running check before creation intent; after durable create-begin, full native/current before any create request bytes. After error-free201 plus exact created exec inspect, existing full original native/current before local create ACK. |
| exec-start | After created ACK, existing full original native/current in start hook; after durable start-begin, full original native/current before req.Write sends upgrade bytes. Keep exact101/framing, joined IO and terminal inspect semantics unchanged. |
| exec terminal result | Existing full original running/native/current before local terminal ACK, followed by existing full original native/current before a successful caller result. A policy-refused status closes without a usable result, as currently. |
| pause/unpause | Existing full native check of old phase before begin and again after durable begin before POST; full new requested-phase native check after204 before ACK and again after ACK before success. Keep the095 post-publication requested-phase correction. |
| export | Existing full current/native frozen checks before and after content read remain; no export after failed publication, unknown/pending action or closed session. |

In the current call graph, created ACK is immediately followed by the start hook's full native check before any new action, and terminal ACK is followed by the outer exec wrapper's full native check before a successful result. Those are essential; a local publication success cannot be returned through a new shortcut that bypasses them. A valid ACK can be visible on disk before a subsequent full check fails; that was already possible with full publication. It remains an inert retained claim on failed return, never authority to resume, export, delete or report success.

The local held bracket does not check live caps/seccomp/UID/resource/API policy or requested freezer phase by itself. Those full predicates must stay in native/check at the boundaries above. A proposed future caller that relies only on this helper would violate the contract. Avoid a generic API whose name implies full validation; keep the distinction explicit in code and tests.

## Counterexamples and required negative controls

- Calling the local path before native-start ACK, from legacy/retrospective metadata, with recovered/blocked/failed/closed state, wrong mode, substituted API/session/CID/TX/identity/Parent/locator, or with allocation/remove/unknown event must refuse before appending/requesting.
- Change binding, runtime/root/marker/lease/record identity, same-TX namespace or held process/data/parent custody during file/directory publication. The local postcheck must fail permanently; no next request, usable terminal result or export. Restore does not revive the original controller. Publication faults at open/write/short-write/sync/close/directory/replay retain the existing poison and failed-return rules.
- Change full static policy or requested running/frozen phase during publication while retaining valid held handles. The next full boundary must independently detect the change: begin path submits zero POSTs; created-ACK path submits zero exec-starts; terminal ACK returns no result; pause/unpause ACK returns no success. This is the concrete095 regression to preserve, not a local-held success test. Successful restoration before the later snapshot is an acknowledged sequential-sampling limit, not evidence that no drift occurred.
- Cancellation or deadline expiry in local pre/write/post/native boundary must close/cancel/join as before, never trigger automatic unpause/pause/stop/delete. Native-start receipt and first-custody windows retain the old full publisher behavior and unsupported outcomes.

## Precise unit and actual-native evidence

Unit/static verification must show g.current/g.native predicates, transport/observer/source5a rules and all full call sites above remain unchanged. Make a call-order test require full checks on the correct side of durable publication, first request write, ACK and result/export. Count no resource API GETs inside the new local helper as a performance assertion only, while requiring fresh binding, journal and held callbacks on each invocation. Zero resource GETs is not its safety proof. Preserve old helper rejection/canonical/fault tests and add the new closed-helper misuse cases. Re-run existing095 strict preallocation and post-ACK phase controls.

Actual native rootful Linux amd64/arm64 must rerun the same24-record,11POST,3terminal-command, pause/export/unpause fixture under the unchanged180-second fixture and210-second process caps, plus all previous regressions. Preserve F1-fixed exact record/durability/route/exec-inspect trace checks. Record corrected source and actual duration; faster completion cannot substitute for exact checks or the still missing full fault matrix.

Add actual own-fixture phase/static-policy and held-custody change at publication seams, and actual ACK-storage failures: prove the required subsequent full boundary refuses before another request or caller result and leaves no producer cleanup. Test the independently selected actual binding with genuine connections, not synthetic cached acceptance. Existing trace hooks cover explicit lifecycle/exec/archive requests, not every API read made inside full native/current; if claiming full checks actually executed, add safe phase/counter evidence or separately qualified recording at those exact real helper calls. Do not infer it from fewer traced requests or from source alone.

ARM64 pass and AMD64 standalone180s failure facts are parent/backend-review evidence, not a new runtime attestation by this reviewer. This review neither diagnoses every duration nor promises this change will finish below the cap. Preserve failed source runs as failed, and rerun corrected sources. Full crash/lost-reply/late-action/barrier/recovery/Work and all complete-product gates remain mandatory.

## Prior test-split retention note

The earlier static split addendum reviewed skip/source/report association, not a complete outer-finally retention proof. A separate backend reviewer found the new standalone forward failure was not tracked after the old lifecycle pending flag cleared. That history must remain separate. At46cf61 the harness sets forward_pending before the standalone call, clears it only after validated successful administrator-teardown evidence, and forces cleanup_ok=false/profile retention while pending; no name adoption or new forward cleanup is introduced. This note supersedes the earlier harness hash for that retention scope and does not claim the earlier failed embedded4b run lost its profile (its old lifecycle_pending remained true). Full retention verification belongs to the separate backend review; no actual failure-retention execution was performed here.

## Exact reviewed baseline hashes

| File | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `internal/guard/podman_provider.go` | `c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c` |
| `internal/guard/podman_exec.go` | `3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4` |
| `internal/guard/podman_journal_store.go` | `7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64` |
| `internal/guard/podman_journal_model.go` | `bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4` |
| `internal/guard/podman_journal_binding.go` | `fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa` |
| `internal/guard/kernel_session.go` | `72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5` |
| `internal/guard/podman_observation.go` | `e5f1c47ccc9346d0996fc00dd1b5d3582bdd88e8c3d88c2c4cbfc012393b34ac` |
| `harness/podman_discovery.py` | `7ec77af74b8d65d8ba66e1320625f64016787f70869b1d78bdb181d58c50d762` |
| `docs/design/PODMAN_PROVIDER_PROTOCOL.md` | `70a825ee558d4aa6144bdaad37d1e4f018f1f0f76cb04478b539093881fc2e99` |
