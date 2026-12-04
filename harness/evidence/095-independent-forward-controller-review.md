# Bounded forward-controller implementation review

## Scope and disposition

Reviewed the internal uncommitted forward-controller wiring over `52848bc60d9970a1ada3f6286710c9822b73c557`, with early design093 as its contract. Source was copied to `/workspace/scratch/anv-provider-controller-review-_rvjtb8a` before testing, then refreshed for the two review corrections and associated unit tests. Initial, intermediate and final source hashes are retained. Final scoped hashes match the shared files; recorded shared HEAD remains the baseline at this checkpoint. No shared edits, delegation, credentials, provider/daemon/network invocation, privileged execution, commit or push was used. Tests run only against isolated synthetic model/files/memory connections and preexisting own-child storage controls.

**Two bounded logic/semantic gaps were identified and corrected; no unresolved confirmed defect remains within this static/unit scope.** The new native producer acceptance fixture being prepared separately is excluded from the copied snapshot and this review. No actual new forward request, native request/event order, state-change during publication, delayed/lost reply, ACK-storage-fault or controller crash experiment was run by this reviewer. The prototype remains under qualification; neither code inspection nor existing baseline acceptance qualifies these new provider paths, barriers, recovery or public Work/source/auth/cleanup admission.

## Preserved findings and corrections

1. **Pause/unpause post-publication state check.** The initial transition performed a full requested native frozen/running check before ACK storage, then returned `g.publish(ack)`. That helper's final `current()` accepted any supported API state as Present and checked held descriptors without re-establishing requested freezer/running state. A phase change during publication could therefore leave that final generic check satisfied while transition returned success. No unprivileged trigger was demonstrated; this was a concrete postcondition-consistency gap under concurrent phase change, not an isolation escape claim. Final transition requires full `g.native(ctx, paused)` after successful ACK publication and fail/closes on refusal. The author also added exact created API snapshots before/after container ACK publication. Static ordering is corrected. The actual native publication-phase-change fault fixture remains pending.

2. **Provider preallocation inherited permissive legacy404 handling.** Initial journaled create called legacy prepareCreate, whose exists operations qualified only numeric response404 and discarded the body. It could therefore submit an allocation request after an unrelated/malformed404 that the exact observer treats as Unknown. I did not observe such a native service reply. Cached4.9.3 volume creation only ignores an existing name when explicitly requested, which the fixed spec does not do; no successful adoption of an existing volume was demonstrated. The defect was allocation after unqualified absence. Final journaled create selects `prepareCreateStrict`; this uses the strict derived work-volume exists variant and a separate generated-name-only container-preallocation GET with fixed external=false and exact canonical transaction spelling. MIME/encoding and exact cause/message/response validation occur before absence can advance preparation. Legacy prepareCreate rejects journaled mode and retains its old behavior for legacy callers. The new name variant is excluded from the arbitrary-CID observer selector and exposes no public probe. Product and independent wire controls verify the corrected envelope and malformed-target/status/schema/header refusals, including preserved legacy interpretation.

Initial controller hash before these corrections was `1e9638f3740e8b0b5b81cf8509c5a8bd0ac656fc734f9b29c73211a360487104`; initial operations hash was `1b82c1fe975055a4670ebe75568baacafba29aed606111a7910d25fa254f4e11`. Final hashes appear below. The manifest also preserves the intermediate native-postcheck correction before strict preflight.

## Controller, ordering and failure checks

Construction selects the existing explicit API, pins requestDial to its authenticated dial method, validates the independent binding, exclusively creates a fresh private journal and publishes its provider marker before returning. No loaded/recovered controller constructor or endpoint/dialer input is introduced. Internal fixtures may tee that same authenticated connection; no production alternate routing source is accepted. Every controller operation has one serialized owner/mutex and a context linked to constructor lifetime. Close cancels that lifetime before waiting for the owner, then releases its session/journal handles only.

Volume and container allocation are split: prepare is read-only; each durable begin and binding/current postcheck precedes its fixed POST; validated schema/ownership precedes ACK publication. Container return additionally checks exact created state around its ACK. Receipt/in-memory acknowledgement flags are not treated as durable facts. Candidates and any request/validation/publication error close the forward controller rather than retry, adopt, compensate or delete. First native start captures the original strict running session, Parent and exact retirement locator, binds them to the original intent/CID, persists native ACK and rechecks full original custody afterward. The same session is reused, never reacquired after failure.

Exec has four hooks: durable create-begin before exec-create POST; full created ID/CID/config inspect and native facts before created-ID ACK; exact retained ID and durable start-begin/native postcheck before upgraded start can write HTTP bytes; and bounded full framing, EOF/joined finite pumps, exact terminal inspect plus original native custody before terminal ACK.101 is never completion. Outer success requires another full native check. Any failure returns a zero execution result, withholding output/status/terminal/export eligibility even if complete ACK bytes survived. Refused125–255 can be recorded as terminal metadata but cause permanent controller failure rather than successful workflow continuation. Existing finite IO/cancellation/frame/terminal helpers retain their bounded closed protocol; no borrowed stdin/reader is added.

Pause/unpause retain exact original native checks before dispatch and after reply/publication, with no compensating requests. Frozen export requires paused/no-pending journal state and original custody, uses the existing bounded archive/path/frame validation through the held original session, rechecks journal/native state after read and withholds bytes on failure. These remain sequential state/custody measurements, not a no-further-action barrier or global stable-state promise.

Failure/close submit no provider request. They cancel owned request contexts and close local session/journal custody after synchronous IO helpers return/join. No delete, stop, service restart, host PID signal, prune, destructor cleanup or legacy lifecycle cleanup call is reachable from them. The immutable journaled lifecycle mode separately rejects legacy create/prepare/transition/exec/export/remove/removeContainer, including when acknowledgement flags remain or the controller/journal is unavailable. The protected stage helpers are internal implementation plumbing, not public admission. Recovered/poisoned/failed/closed/canceled states refuse further controller actions and usable results. Metadata/common lease closure does not settle daemon handlers; complete failed-return bytes stay inert on reopen under the previously reviewed provider model.

## Independent verification and its limits

Go `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Subprocesses clear inherited ANV_* and set GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off. Race tests use CGO_ENABLED=1; cross-compilation uses CGO_ENABLED=0. All commands run in the isolated copied snapshot, not the concurrently changing shared tree.

- After native-state correction: `go test -race -count=1 -v ./internal/guard -run '^Test(JournaledPodman|V2ProviderProtocol|V2NativeStart|V2Journal|PodmanExec|PodmanFinite|PodmanArchive|WorkFile|FrozenFile)'` — PASS, exit0,16.449s. Existing model/native/legacy stream/archive regressions and new immutable-mode/no-API/failure/cancel-before-owner-close controls execute. Historical output retained.
- After strict preflight: `go test -race -count=1 -v ./internal/guard -run '^Test(JournaledPodman|V2ProviderProtocol|PodmanObservation|PodmanOperation|PodmanExec|PodmanFinite|PodmanArchive|ReviewProviderStrictPreallocationProtocol)'` — PASS, exit0,25.153s. Includes new product strict preallocation test, all3355 old/new create-gate comparisons, existing observation/request identity/cancellation cases and independent memory-wire controls. No actual controller allocation/native operation is invoked by these tests.
- The independent preallocation control checks exact generated-name/external=false GET, qualified native-style404 without ID echo, rejection of numeric-only/wrong-cause/extra/empty/noncanonical/MIME/encoding responses, rejection without dialing for full CID/short/traversal/query targets, and intentional preservation of the legacy numeric-only404 behavior. Source is preserved below.
- Final `CGO_ENABLED=0 GOOS=OS GOARCH=ARCH go test -c -o review-builds/TARGET ./internal/guard` for Linux/Darwin/Windows, each amd64/arm64 — all six PASS, exit0. Prior preflight-fix compile results are retained separately. These are compilation checks, not six-platform native execution or Darwin CGO/keychain qualification.

The zero-API guard tests meaningfully detect legacy fallbacks by giving acknowledged lifecycle flags without an API, and detect result/export leakage after failure. They do not prove successful durable begin→actual request bytes→qualified reply/native fact→ACK ordering against Podman. Positive/fault/kill/lost-reply/delayed-action/permanent-no-cleanup traces on the real source-free Linux service remain required, including the corrected ACK-state-change cases. Existing source5a7e45e API snapshots/native storage/retirement acceptance does not substitute for this increment. There is no deletion/barrier/recovery/public Work admission, and all full-product gates remain unchanged.

## Exact operative source hashes (SHA-256)

```text
c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c  internal/guard/podman_provider.go
23d201043064a2389cf4012204196c666f3c476f3cf81f5c8cd98156a19465cd  internal/guard/podman_operations.go
3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4  internal/guard/podman_exec.go
a649cb165d4f95f3423d6013198d0cc8483f8b4075a685de30aa57326fb4ad71  internal/guard/podman_archive.go
bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4  internal/guard/podman_journal_model.go
7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64  internal/guard/podman_journal_store.go
06bcce7ae829064f89ab5d07cd574b072b50ae295c75ed2041d46638461e81f7  internal/guard/podman_provider_model_test.go
1f57fa497e24325b02e332cf356dd594d1889a360f23a353c0ac91cb0ad4b5e8  internal/guard/podman_provider_test.go
e5f1c47ccc9346d0996fc00dd1b5d3582bdd88e8c3d88c2c4cbfc012393b34ac  internal/guard/podman_observation.go
```

Pinned baseline context:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5  internal/guard/kernel_session.go
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
```

## Preserved local evidence (SHA-256)

```text
41ff7f82531627d8901b7927284e2f3338284d76a041e89e4c19e19a7096b495  /workspace/scratch/anv-provider-controller-review-tests.log
0306003d72c349b1fa9c5302bd01d60e6d79ee94267239ee9cf88a5e176bf2ac  /workspace/scratch/anv-provider-controller-review-compile.json
99ccee1cb8eed2d7b4fb5596af5f32a8bc98b48fb05ddc057c27f7997ea4a8f8  /workspace/scratch/anv-provider-controller-review-strict-preflight-tests.log
0306003d72c349b1fa9c5302bd01d60e6d79ee94267239ee9cf88a5e176bf2ac  /workspace/scratch/anv-provider-controller-review-final-compile.json
647e5532914163cd048cef6c853968a20a0d0e32900387d23b2056af04708826  /workspace/scratch/anv-provider-controller-review-_rvjtb8a/internal/guard/reviewer_provider_preallocation_test.go
```

Full initial/intermediate/final source and evidence manifest: `/workspace/scratch/anv-provider-controller-review-manifest.json`. Separately added provider acceptance fixtures and actual runtime outcomes are excluded until their own bounded review/qualification.
