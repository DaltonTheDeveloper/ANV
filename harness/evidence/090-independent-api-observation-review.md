# Bounded exact API-observation implementation review

## Scope and result

Reviewed the uncommitted core/protocol/static-policy increment over `0860ba565629aa7d10f02cfe793b262ca804024c`. Read AGENTS.md, PLANS.md and the early design review `/workspace/scratch/anv-api-observation-design-review-0860ba5.md`. Copied the baseline plus the six in-scope modified/new files to `/workspace/scratch/anv-observation-review-lel7k5yg` before tests. Initial/final component hashes match the shared tree at the recorded baseline HEAD. No shared edits, privileged execution, daemon/provider calls, external network, credentials, commits, pushes or delegation. Local protocol tests use synthetic in-memory connections and fixed captured synthetic metadata only.

**No confirmed correctness or security-boundary defect was found in this bounded core scope.** Actual new controlled running/paused/exited schemas, real response summaries and disappearance/ownership fixtures are being added separately; they were not inspected or executed in this component review and remain required before actual API-state qualification. No provider-order, action-barrier, recovery, deletion, volume-generation/native-parent, public Work/source/auth or full-product authority is granted.

## Implementation checks

Unknown is the zero result and all malformed request/binding/transport/status/schema/policy/cancellation/mixed-sequence failures return an empty Unknown plus error. Partial inspect/absence bytes are discarded. The internal observation wrappers validate the independent binding and full CID or derive the only permitted work-volume from the transaction/protected provision; returned metadata never selects endpoint/profile/runtime/image/transaction/CID. A full fresh binding is compared before and after the bounded observation. The actual request transport retains its independent existing same-connection service authentication before/after each request.

The four appended operation variants are closed GETs only: full-CID exists with fixed `external=false`, full-CID inspect, and exact derived work-volume exists/inspect. They introduce no mutation/list/adoption/retry/fallback route or arbitrary target input. The existing operations' numeric enum values and 404 semantics remain unchanged. The whole observation has a10-second child context; per-request fixed-route/header/body/deadline protections remain. New-only header checks reject any Content-Encoding value, multiple Content-Type values, non-JSON200/404 or unsupported parameters, and invalid204 framing. Native204 need not declare JSON content type.

A qualified initial exists404 accepts exactly three fields: numeric404, the route-specific exact cause and a bounded nonblank message. Duplicate/escaped-equivalent keys, extra/missing/null/wrong-type fields, unrelated causes, trailing/oversize/deep JSON and status/content-type errors refuse. No ID echo is required or interpreted, and raw error messages are neither printed nor used as identity. Present requires204, validated200 inspect,204 and final unchanged binding. Inspect404/failure, policy failure or final404/error remain Unknown; they do not become Absent. Returned inspect and absence buffers are independently copied snapshots.

The container observer accepts only explicit created/running/paused/exited status/boolean/PID tuples, requires typed canonical nonnegative32-bit PID values, exact Running/Paused/Restarting/Dead/Error and typed OOMKilled, and rejects unqualified transient states. Static identity/ownership/name/runtime/image/command/env/user/namespaces/resources/caps/no-new-privileges/read-only/sole-derived-volume policy applies to every state. The paused tuple correctly expects Running=false. Exited does not mean successful completion, native retirement or a signal target. Volume policy validates exact derived name/label/mountpoint/options/ownership declarations, without claiming original generation or Parent custody.

The create validator extraction changes only check ordering and factors common static policy. Independently compared the copied historical function with the actual0860ba5 Git blob after undoing only its function-name rename: body/text match exactly; SHA-256 with the terminal newline is the provenance's `580b8ed513938c4b767fcba7c0ada2e5aac2d9f2e271e3119ae95cda18e9c8c8`. The old created wrapper retains its original created-state check and accepted/refused behavior. Differential tests cover3355 old/new cases across both historical architecture captures and the synthetic workspace model. The corpus tests equivalence; synthetic state edits are expressly not native running/paused/exited proof.

## Independent verification

Toolchain: `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Every subprocess removed inherited `ANV_*` and set `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`; race runs used `CGO_ENABLED=1`. All tests/builds ran in the isolated snapshot.

1. `go test -race -count=1 -v ./internal/guard -run '^Test(PodmanObservation|PodmanOperation|PodmanImageAndWorkspaceProfileVariants|PodmanProfile)'` — PASS, exit0,13.315s. All four new observation groups PASS; differential_created_cases=3355. Existing operation/profile controls also PASS.
2. `go test -race -count=1 -v ./internal/guard -run '^TestReviewObservation'` — PASS, exit0,1.108s. Independent synthetic controls cover empty/multiple encodings, ambiguous content types/parameters,204 framing, pre/post identity errors with exact dial counts, Unknown without partial bytes, absence-buffer ownership, cancellation during final binding, contradictory booleans/errors across supported states, escaped duplicate error keys, noncanonical numeric404, null response and oversized message.
3. `CGO_ENABLED=0 GOOS=OS GOARCH=ARCH go test -c -o review-builds/TARGET ./internal/guard` for Linux/Darwin/Windows, each amd64/arm64 — all six PASS, exit0. These are compilation checks, not native-platform execution or Darwin CGO/keychain qualification.
4. Historical validator extraction was independently text-compared to pinned Git source; exact result is preserved in the legacy-copy JSON. No modified-old-validator or regenerated current implementation is used as the reference.

## Limits retained

Exists/inspect/exists is not a transaction or stable-current-state guarantee. Present describes the validated inspect snapshot between positive lookup responses; it may already be stale. API Absent describes a qualified exact Libpod lookup, not external storage, task/cgroup/mount retirement, completion of another handler or erasure. A named volume can be replaced/recreated with matching API declarations, so its generation remains unproven. These reads cannot settle an unknown earlier DELETE, qualify a barrier, authorize retry/removal or upgrade a legacy/no-first-custody history. No new actual provider state matrix or full six-native execution was run locally. All remaining mandatory native/VM/online/full-product gates stay separate.

## Exact reviewed source hashes (SHA-256)

```text
43258d5be929df651a399ae1b174acb76820669bbcb12bcd5412d0e302e24e83  internal/guard/podman_observation.go
2be7fa777f0bfdd36beebc7c005104b97a7c1fdc9c70754ee5fffb9bbf473de6  internal/guard/podman_observation_test.go
b04f2d7a55650a45cd8f21e7bd070d810802cb1a99efac05613c3b79070f5d73  internal/guard/podman_observation_legacy_test.go
8fcf387a45907f94c31942139050ab2e671233203d90cbeaed461d6c3c5c4d95  internal/guard/podman_operations.go
3115870560f7a858d84d143d0a75675ba2fbae90ad20b261c7d641c25529043f  internal/guard/podman_profile.go
6f4ff40f9658ac447224bd4e49d17cca3e614e7fc285b9317bf8361a0a1a8850  harness/evidence/089-created-validator-provenance.json
```

Context hashes:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
```

## Preserved reviewer sources/results (SHA-256)

```text
77d274d93eb046d6574ad1a8c8fe40141b93635bc941bf5839cb022b2edab022  /workspace/scratch/anv-observation-review-component-tests.log
8ba0c106f7e85132410cf2c52ca260606b13619e3db1b206f3f336b8f9be6891  /workspace/scratch/anv-observation-review-independent-tests.log
964114c41f57baac2650fb782adb55cc3929952f0bf0017405603a57e0ebfdf0  /workspace/scratch/anv-observation-review-compile.json
6c5471d46bbfa3c63ad8a84b717293a4c4cbe57e5407a728d89676e60bf82139  /workspace/scratch/anv-observation-review-legacy-copy.json
142636cec39663b39960f08b9902a15963bd3248b3efcf24bc021c8e614e7185  /workspace/scratch/anv-observation-review-lel7k5yg/internal/guard/reviewer_observation_test.go
```

Full source/evidence manifest: `/workspace/scratch/anv-observation-review-manifest.json`. This report does not replace early design or later actual-service/fixture/native qualification.

## Actual-fixture/harness static follow-up

Reviewed the subsequent `podman_observation_acceptance_test.go`, updated main lifecycle test, native/Python harness and stop-source clarification089, in a fresh isolated `/workspace/scratch/anv-observation-fixture-review-pxgtargv`. Baseline/final shared HEAD at this follow-up is `0860ba565629aa7d10f02cfe793b262ca804024c`; operative uncommitted source hashes are below. The production observer, operation and profile predicate hashes remain identical to the initial core review. Product test additions include the fifth per-request identity/cancellation group. No provider, daemon, privileged operation or actual acceptance fixture was executed by this reviewer.

One confirmed **harness evidence gap** was raised and corrected. The initial Python API assertion block validated individual recorded requests with `for request in row['requests'] or []`, permitting a Present artifact with an empty trace. It also did not independently require each exact route/status sequence, and some ordinary wrapper phases intentionally had no trace. An AST-extracted synthetic positive block with `created.requests=[]` reproduced that acceptance; the initial harness source and reproduction log remain preserved. This was an evidence-strength finding, not an observer core escape.

The author now keeps the initial two ordinary-wrapper absence controls and separately performs real traced observations for their evidence. Python requires nonempty exact full-CID/derived-volume exists/inspect/exists routes with204/200/204 and successful exchanges for every Present phase; exact one-request qualified404 for every Absent phase; the independently derived control-volume204/200 sequence; and mixed exists204/inspect404 with the failed inspect exchange. Only explicitly named wrong-image/wrong-transaction ordinary-wrapper negatives may have null traces. Request method, dial count, actual serialized verification, wire/status agreement, content type and encoding are checked. The final AST controls reject the reproduced empty/null-trace failure and other route/sequence/method/status/success mutations.

The recorder wraps the **same** connection returned by the existing authenticated dial. It does not preflight one connection then submit on another. It bounds request/response tee storage, guards buffers/dial count with a mutex, copies snapshots under that mutex and parses only the memory copy for safe header/status summaries. Traces are used serially by this fixture, rather than advertised as a general parallel trace API. The exact successful synthetic inspect bytes are retained as base64 plus SHA-256, independently of RawMessage whitespace compaction; Python verifies hash and parsed-object equality. No raw error message/body is printed or stored: absence retains only fixed cause/numeric status, structural booleans, bounded message length and body digest; failed inspect diagnostic strings are limited to known state enum values. Unknown records contain no inspect/absence/state snapshot.

The fixture stop is an explicit test-only fixed POST `/containers/FULLCID/stop?timeout=0` on the same selected authenticated API. It checks exact owned lifecycle state before submission, bounded response, error-free204 and postidentity. Main invokes it only after all finite exec/frozen export calls have returned, the separate fault session is closed, and the retained session/data handles are explicitly closed/refused; independent Parent metadata handles remain for their existing unmount controls. There is no production stop enum, CLI fallback, host PID signal or broadened observer endpoint. Clarification089 predicts native exited after HTTP stop+cleanup, but the fixture still requires the actual supported exited response; it does not relabel stopped/transient/error into exited. Failed/unknown stop remains a failed outer fixture.

The disappearance control first obtains actual exists204, then calls the existing acknowledged exact-CID removal as a separately scoped administrator action, then requires the observer's actual inspect404 to produce Unknown. The removal clears its existing acknowledged/attempted flags; the subsequent main `removeContainer` is a no-op, not another DELETE. The GET trace explicitly excludes the administrator mutation, and the result says `observer_submitted_delete=false`. The final native-retirement/Parent/volume teardown controls and original loaded-locator distinction remain. This proves only an ordinary acknowledged fixture sequence, not lost/error DELETE completion, late-action exclusion or recovery.

The wrong-label volume has a distinct deterministic domain-separated never-reused control transaction under the new disposable profile. Initial exact404 prevents adoption. Only an error-free create response validated against the existing strict org.anv.discovery volume schema sets acknowledged ownership. The org.anv.run observer must return Unknown; create-only lifecycle collision refuses before attempt flags or CID assignment. Cleanup revalidates exact control ownership, attempts one nonforce removal, requires qualified exact absence, and marks completion. Unknown create is not given cleanup authority; an attempted/failed remove is not retried by the deferred fallback. Errors remain test failures and the existing outer lifecycle-pending barrier retains the failed/unresolved dedicated profile. This is narrowly authorized fixture administration, not general volume-generation or production cleanup proof.

The final schema requires18 aggregate checks,17 API records, five new native common PASS markers and the exact3355-case differential count. It retains `provider_order_qualified=false`, API-snapshot-only/no-native-custody/no-cleanup-authority facts and no Work/recovery/barrier/public admission. No further confirmed issue remains within this fixture/harness scope; actual response/state/cleanup acceptance on both native architectures remains pending CI.

### Follow-up independent commands

Same Go1.27.4 toolchain and cleared `ANV_*`/offline module environment as the component review. All operations run in the follow-up isolated snapshot.

- `go test -race -count=3 -v ./internal/guard -run '^TestReviewObservationRecorderConcurrentForwardingAndBounds$'` — PASS, exit0,1.091s. A net.Pipe synthetic echo transfers unchanged bytes while request write, response read and capture cloning run concurrently; recorded prefixes remain separately copied and bounded at16KiB/32KiB. No service or network socket is opened.
- `go test -race -count=1 -v ./internal/guard -run '^Test(PodmanObservation|PodmanOperation|PodmanImageAndWorkspaceProfileVariants|ReviewObservationRecorder)'` — PASS, exit0,14.824s. All five new observation groups execute; differential_created_cases=3355. The acceptance helpers compile but are not invoked by this selection.
- Final guard test-binary compilation for Linux/Darwin/Windows, each amd64/arm64, with the prior `CGO_ENABLED=0 go test -c` command pattern — all six PASS, exit0. Final Python AST parsing also PASSes. These are not six native runtime executions or Darwin CGO/keychain proof.
- `python3 /workspace/scratch/anv-observation-fixture-harness-controls.py` — reproduced the initial accepted-empty-Present-trace gap using the preserved initial source only.
- `python3 /workspace/scratch/anv-observation-fixture-harness-final-controls.py` — PASS for the final extracted real API assertion block's positive synthetic envelope and27 negatives: empty/null/missing traces, changed routes/statuses/success, missing final exists, mutating method, extra dial, unverified serialization, encoding/type faults, wrong control/reference derivation, failed cleanup/refusal, Unknown leakage, false authority/custody, corrupted base64/hash/parsed inspect, wrong stop route or handle-closure fact and failed binding refusal. This runs assertions only, never harness main/provider administration.

### Exact operative follow-up sources (SHA-256)

Earlier component/initial-gap hashes remain historical in their manifests. Current follow-up sources:

```text
43258d5be929df651a399ae1b174acb76820669bbcb12bcd5412d0e302e24e83  internal/guard/podman_observation.go
ac9fbebc8f3c4d4536497e58e9497ac66d367f1dfac18aa60925c6fdbd606efd  internal/guard/podman_observation_test.go
b04f2d7a55650a45cd8f21e7bd070d810802cb1a99efac05613c3b79070f5d73  internal/guard/podman_observation_legacy_test.go
c745d3b1b7a61eef1243bc5ef6850d12e7089c3b1949ebe763ee725450f21547  internal/guard/podman_observation_acceptance_test.go
8fcf387a45907f94c31942139050ab2e671233203d90cbeaed461d6c3c5c4d95  internal/guard/podman_operations.go
3115870560f7a858d84d143d0a75675ba2fbae90ad20b261c7d641c25529043f  internal/guard/podman_profile.go
2bda61a692b3131174364a7b8a9ca70e5c25057669f8bbda61cd95caab9bfa04  internal/guard/podman_operations_acceptance_test.go
a422e2141d108fc5ff1b444556b580791434882d84c5591a40ff4275eac276f1  harness/native_core.py
3ec8b6178382f4a4e94d8cc07fec287164df6e3ab143785ca57859b37ab77949  harness/podman_discovery.py
6f4ff40f9658ac447224bd4e49d17cca3e614e7fc285b9317bf8361a0a1a8850  harness/evidence/089-created-validator-provenance.json
a1c4778db6388cd137ec7120409c870e81e486ea21e0aa4a0dde44d3b60565bb  harness/evidence/089-native-stop-fixture-clarification.md
```

Preserved follow-up evidence:

```text
a52df48fc063d1d9e7857242e51b7b7255a98be95254965fe736a9eb3da4f3b3  /workspace/scratch/anv-observation-fixture-review-recorder-tests.log
2001c1dff2a0d63aa7ed1d8eaaf031ef3cb7709f7faab45845c4b4808e65eff1  /workspace/scratch/anv-observation-fixture-review-final-tests.log
d43c96cae61d1cccec06a044895f7f3d81560cafd33a1059c3e89da0939ce9aa  /workspace/scratch/anv-observation-fixture-review-compile.json
b139d91ac2e0a5b250da5d7ce5a16b3e1a087f58d7f7c9ffcdcbdbae03446ff0  /workspace/scratch/anv-observation-fixture-harness-initial.py.txt
f823b8d3ad1f98f80a1f0395cb0745fdc08641a441f94424e9892ca9aad5a73e  /workspace/scratch/anv-observation-fixture-harness-controls.py
c7dd5eca9edc5f9c1b32191924c8cd92c89119d12adcd420893762b7f31d564c  /workspace/scratch/anv-observation-fixture-harness-controls-initial.log
8dcc1d2e0c5f123a1eea06e9c02ce9f8a2183e04ca3dd2bf5e3095ba19cd1927  /workspace/scratch/anv-observation-fixture-harness-final-controls.py
6c84cedbe3bc6b9d0611f57005aa7f8818ff3f15ad55e39d7107f7245366b138  /workspace/scratch/anv-observation-fixture-harness-controls-final.log
5c13d2467337837c537f82b0a4656e9860b039d7cc0aed3c8f6ae9b369f11e16  /workspace/scratch/anv-observation-fixture-review-pxgtargv/internal/guard/reviewer_observation_capture_test.go
```

Full initial/final follow-up manifest: `/workspace/scratch/anv-observation-fixture-review-manifest.json`. Native actual CI remains required; no provider ordering, barrier, recovery, volume generation, public Work or full-product claim is added.

## Committed documentation/evidence and prepared-proof follow-up

Read source `5a7e45e346e058dae9cb05c3a270033ffa358941`, the new PODMAN_API_OBSERVATIONS design document, leading current-phase HANDOFF/FINAL_REPORT text,090 review/local-verification manifests and results, plus the two prepared scratch artifact-verification scripts. This is a **static follow-up only**: no producer/replay end-to-end run, code tests, provider, native-runtime, credential or network operation was performed. The scripts were reviewed while prepared work awaited complete artifact inputs; no prospective success output was counted as evidence by this static review.

No documentation overclaim or operative source mismatch was found. All11 final source hashes in the fixture review match5a7e45e Git blobs. The090 local-verification148-entry source manifest matched the phase source, and the initial10 preserved independent-review digests matched their files. The earlier core manifest remains its historical snapshot; the later fixture manifest identifies the operative test additions. Current-phase wording explicitly retains under-qualification/pending actual execution, API-only snapshots, unsupported state/generation/custody limits and no mutation ordering, barrier, recovery, cleanup or public Work authority. Earlier35e5c90 native-storage claims stay historical and separate. The full objective/release blockers remain.

Raised and statically reverified the following prepared-proof corrections before execution:

- The producer originally used assertions without an optimized-Python refusal. It now exits on `not __debug__` before reading/writing proof data; replay already guarded this. Assertions cannot silently disappear into a success-producing run under python -O.
- Backend managed source was originally only recorded, and replay compared it with that derived item field. Both scripts now bind managed/unmanaged reports to explicit expected workflow-run→push/PR commits, require the two candidate source commits to share the exact pushed Git tree, and bind both architectures to each expected backend run. Native reports additionally require exact source, report target and runner system/architecture consistency, native execution and no translation.
- Counts alone originally permitted duplicated native targets. Both scripts now require12 unique artifact IDs, exact six native targets, the two candidate artifacts and one backend artifact per architecture/run, retaining all required native test/death-boundary/differential evidence. This prevents six copies of a subset from standing in for six platforms.
- The producer now explicitly requires HEAD to be the tested5a7e45e before its exact-Git archive comparison. Replay uses a private shared local clone pinned to the pushed source for blob comparisons after later documentation commits. Its previous dependence on a possibly missing non-ancestor PR Git object was replaced with preserved raw PR commit bytes: SHA-256, Git commit SHA1 OID and exact first tree header are checked against the actual pushed tree; each candidate archive still undergoes exact blob/mode/marker verification. The eventual raw commit evidence has an explicit `.gitattributes -text` rule so checkout cannot silently change those bytes.

The lifecycle report has **no source_commit field in the pinned schema**. Both scripts require that absence rather than inventing one. Its source attribution is therefore only through the same digest-verified ZIP/artifact ID and explicit expected workflow job/run mapping, paired with managed/unmanaged source checks in that artifact. It is not an independently self-attested lifecycle source field or standalone provenance proof. Trusted connected-download metadata, expected run IDs and exact artifact inputs remain prerequisites.

Both prepared `validate_api` functions were AST-compared against the strengthened API assertion block in committed `harness/podman_discovery.py`: they match exactly. The raw base64/hash/parsed equality, per-phase nonempty exact route/status/success sequence, header/dial checks, mixed-sequence Unknown, explicit two untraced negatives and no-authority facts are retained. Static inspection also preserves ZIP digests/path/duplicate bounds, internal checksums, exact Git source archives, six native build pairs/cross-candidate bytes, required new groups/eight death stages/3355 cases and prior custody/retirement/finite-exec evidence. Python AST parsing passes; this does not establish that complete real artifact inputs satisfy the scripts or that the scripts have run successfully.

Noted an archival gap:090 initially preserved independent control logs/manifests but omitted their two Go control source files. The author has now copied them as `090-independent-observation-controls.go.txt` and `090-independent-recorder-controls.go.txt`; all12 entries in the updated preserved-review index match. These archival/evidence-attribute additions are working-copy follow-up changes, not new product predicates or retroactively part of5a7e45e.

Exact documentation/evidence/attribute hashes observed in this follow-up (SHA-256):

```text
18bee484b2a8d4345e35dc7b1a18e2947b6204ba959d092af29ccb15682ef5b7  docs/design/PODMAN_API_OBSERVATIONS.md
2b330db999e27b530073e4f790eeb5ff11d6ffc8b7c9f6b3d0e6435a6cb7d38e  HANDOFF.md
4c5c1ca4ddf29e70479b21c35c9b276619e81ad5ba06e8425c2042a93c6172ea  docs/control/FINAL_REPORT.md
e7a6e15c29f68daf2383e647f176cfe7c26d428679f9728e587c639d29df1bf7  harness/evidence/090-verification.md
b65d56bb599eaf33df04b24f506a4a3384c70c0e36fa03d26fb1b4d05ec44357  harness/evidence/090-local-verification.json
dad324cd47411bd91317eb36dfa1e5b2f2fd935b483c0b92874f72fcf4600370  harness/evidence/090-local-verify.log
73f9edee396e1b0d17243288f5226305831f0309f9f60468fd9fe419fb1c69be  harness/evidence/090-api-observation-core-review-manifest.json
ca46f164cb8917fa880c261434a426a70cd27b09a20a94442279c1296cce586b  harness/evidence/090-api-observation-fixture-review-manifest.json
9b352c5fbd13c2990dfc0ed741fd595e39711aef6b42491b858e9d57251e3fa5  harness/evidence/090-preserved-review-hashes.json
20962b1c336aab43987f9b38b556c0ed260f4f612040325c736e0cef85460e64  harness/evidence/090-independent-api-observation-review.md
4b79d69b92e98b5543db399ceb59b9afc626a70d8e86c17c2ea03bcd9907dcf9  .gitattributes
```

Prepared script hashes (static review only):

```text
56066d2d0a189d11e3d72b6e65178e031e44631a4e6af6362dbef4779a4a553a  /workspace/scratch/anv-api-observation-proof.py
f0db6a6637f5b26a95ba0f84c042723293480fbecf92e71e1eb21218ebe8a9a7  /workspace/scratch/092-verify-artifacts.py
```

Exact reviewed script copies and scope/hash manifest: `/workspace/scratch/anv-api-observation-doc-proof-review-hashes.json`. All original findings/checkpoints remain above; full12-ZIP proof/replay and actual current native/provider acceptance remain separate pending work, with no new runtime qualification asserted here.

During final reporting the parent reported successful execution of the12-ZIP producer and a standalone replay in progress. Those newly produced outputs were not independently inspected or executed in this static follow-up; their actual-run qualification remains in the separate results/evidence review. This timing update does not replace any earlier pending checkpoint or expand this review scope.
