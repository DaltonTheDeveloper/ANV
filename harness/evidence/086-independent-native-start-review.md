# Bounded native-start metadata implementation review

## Scope and result

Reviewed implementation initially uncommitted over `4c772ad7c345b1be14e81485b6a8b35bf15c60b3`. The author committed during final reporting; final source commit is `35e5c90ac0c47781b63686ce2f0dd91a8147b11a`, and every operative source hash below was independently compared with both that commit's Git blob and the shared file. Read AGENTS.md, PLANS.md and the early review `/workspace/scratch/anv-native-start-locator-design-review-4c772ad.md`. Copied the baseline and in-scope current sources to `/workspace/scratch/anv-native-start-review-hrhk9dgi` before tests. Refreshed the later process-death, native fixture, harness and getter-poison changes, preserving initial/pre-fix hashes. No shared source edits, provider/daemon invocation, privileged execution, external network, real credentials, commits, pushes or delegation. Local tests operate on synthetic private files and the tests' own child processes only.

**No unresolved correctness or boundary defect was confirmed within this metadata-storage scope.** One getter-failure consistency gap was discussed and corrected during review. The final code, unit/fault/lifetime tests, fixture/harness and format-document hashes match the shared tree. Actual rootful Linux captured-locator fixture execution and all-six native execution are not provided by this reviewer; those CI gates remain pending. No provider ordering, action barrier, crash cleanup/recovery, public Work/source/auth admission or full-product qualification follows.

## Finding and final correction

The initial `recordedRetirement` returned Err when `j.current()` found invalid prefix/custody, without poisoning the live object. Although the returned data is inert metadata, accepting a restored prefix after already observing invalid custody would conflict with the documented permanent-refusal contract for an original writer. Recommended permanent poison on that observed failure, while keeping nil/closed/already-poisoned objects and valid legacy/no-proof refusals distinct. This was a consistency/hardening finding, not a demonstrated provider-authority escalation.

The final getter first guards nil/closed/poisoned, then calls `j.poison()` on invalid current custody. Valid legacy/no-proof lookup still returns Err without poison. Final identity tests distinguish observed replacement/hardlink/tail loss (getter poisons; later load refuses marker), unobserved native-record replacement (fresh self-ID rejection), and unobserved deletion of the valid native tail (fresh shorter starting prefix, no Parent/locator and no ACK/Work resumption). This preserves the honest limit that a fresh reader cannot infer an unobserved deleted valid tail. The final full selected race suite passes after this correction. Initial store hash `40617b9eb8e781fdbeafede491c052133c010bf5c1c3fcdb0b93b2db8d19ff54` remains in the manifest; final store hash is below.

## Model and storage checks

The optional `retirement,omitempty` field is appended after legacy fields and omitted when nil. Exact canonical re-marshaling continues to reject explicit null, duplicate/case-aliased/unknown/reordered/trailing data. Only distinct `start-ack-native` accepts the locator and Parent; all other kinds refuse locator payload. Native application requires starting/pending-start, the existing acknowledged canonical CID, no candidate/closing/done, valid Parent bound to the independent intent, and exact complete binding/CID equality for the valid bounded locator. No CID/binding is adopted from the locator. Generic append supplies nil native payload and cannot publish this event. Legacy parent-only histories remain readable without native proof and cannot gain it through load, later ACK, derived Parent or tail loss.

Native payloads are copied before validation/serialization; the independent canonical locator parser enforces its16384-byte limit, not only structural valid(). Parent values and input/retained/returned Nodes are independently owned. Publication still uses the same exact exclusive create, native/private checks, full write, file sync, close, directory sync and complete held-prefix replay before in-memory advancement. The reader permits at most20480 bytes to identify kind, then enforces4096 for every legacy/unknown event and20480 only for native ACK. No record or cleanup slot is added:128 maximum, paired begin/ACK reservation and five exact modeled teardown records remain.

The large-envelope test exercises16 ancestry nodes, near-maximum allowed path length and maximal-sized native numeric metadata, both parser cap edges, semantic rejection of artificial padding, real storage of a record larger than4096, and an actual128-record history preserving five cleanup slots. It does not treat padded parser-only input as a valid ACK. Copy/reopen tests mutate caller Parent/Nodes and returned Nodes, verify retained bytes/state, active-lease refusal, recovered Work/native ACK refusal, and legacy exclusion. Seven publication faults cover open, failed/short write, sync, close, directory and full-prefix revalidation; each failed original writer stays poisoned without advancing its native claim or state, retains failure evidence and refuses reopen with poison/partial data.

Complete bytes may survive a failed return without a durable poison marker. The permanent product control closes held root custody during synthetic sync failure; an independent reviewer control performs actual file Sync then temporarily moves the same private root so poison cannot be published. Both prove that the original writer stays unpromoted/poisoned while a fresh reader can see the complete stored claim only in cleanup mode. Such bytes do not attest successful original return, capture provenance, provider receipt/order or an action barrier. This is explicitly documented, not repaired by inventing a success marker or discarding records.

## Fixture/harness checks

Eight process-death stages stop the test's own helper at before-open, created, partial, complete-unsynced, file-synced, file-closed, directory-synced and published. Each stage proves the live lease refuses another reader, kills/joins only that helper, then checks exact surviving-record consequences. Created/partial records stay present and refuse load; before-open leaves unresolved starting/no-parent/no-proof; complete surviving bytes reopen cleanup-only and cannot republish/native ACK or exec. These are process-death/page-cache storage controls, not power-loss emulation or provider cleanup.

The actual-service helper takes the original strict live capture and original retained Parent, independently brackets current binding, stores the unchanged locator and Parent, closes the writer and reopens exact private storage. It compares locator canonical bytes and Parent values and refuses recovered Work/native ACK. Main subsequent running/ordinary-acknowledged-delete retirement observations use this loaded locator. Its model prefix is expressly retrospective/synthetic: no started-before-request claim, provider mutation or crash action is manufactured. Python requires the new storage-only classification, all15 aggregate facts, six exact native-locator facts and `provider_order_qualified=false`, in addition to the existing retirement/cleanup assertions. native_core.py requires all seven new common test PASS markers on every native target. The format document accurately limits the extension to metadata claims under qualification.

## Independent verification

Go executable `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Test subprocesses remove inherited `ANV_*` and set `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`; race runs use `CGO_ENABLED=1`. All commands run in the isolated snapshot unless noted.

- Initial `go test -race -count=1 -v ./internal/guard -run '^Test(V2NativeStart|V2Journal|Retirement)'`: PASS, exit0,8.809s.
- Refreshed fixtures before getter correction, selected race suite including reviewer poison-unavailable control: PASS, exit0,9.691s; retained as historical output.
- **Final** `go test -race -count=1 -v ./internal/guard -run '^Test(V2NativeStart|V2Journal|Retirement|ReviewNativeCompleteBytesWithoutPoisonRemainCleanupOnly)'`: PASS, exit0,10.811s. All seven new common PASS markers are present, with all eight child-death stages and final observed/unobserved identity/tail subcases executed.
- Independent `TestReviewNativeCompleteBytesWithoutPoisonRemainCleanupOnly` initially passed alone under race,1.096s, and also passes in the final suite.
- Regenerated the golden fixture using the checked-in generator in a separate exact pinned old checkout `/workspace/scratch/anv-native-start-old-reader-0dziu4dy`, changing only its output pathname to a reviewer-owned scratch file. `go test -count=1 -v ./internal/guard -run '^Test(GeneratePreExtensionJournal|ReviewOldReaderRejectsNativeEnvelope)$'`: PASS, exit0. The14-record output is byte-identical to the committed fixture SHA-256 `0c3873ddd86dd645872f838fc0ec57bd644395fb8e9efebbbae303c101cde1c2`. A new native envelope independently accepted by the current parser/model is rejected by that actual old strict reader; its1661 bytes fit below the old4096 cap, so the control does not rely on oversize rejection. The new-envelope generation test also PASSes.
- Final `CGO_ENABLED=0 GOOS=OS GOARCH=ARCH go test -c -o review-builds/TARGET ./internal/guard` for Linux, Darwin and Windows, each amd64/arm64: all six PASS, exit0. This is cross-compilation, not six-platform native execution or Darwin CGO/keychain qualification. Final harness Python AST parsing passes.
- `python3 /workspace/scratch/anv-native-start-review-harness-controls.py`: PASS for15 extracted real harness assertions against a positive synthetic envelope and22 negative cases, including false/missing native facts, claimed provider order, old classification and prior changed IDs/image/cleanup/retirement/barrier claims. This executes assertions only, not the harness main/provider calls.

## Exact final source hashes (SHA-256)

```text
a39437041c95c094b10619ef8225de94d988238eee54fa7ad7c39565982d33b1  .gitattributes
59a5568fa5c01cb22ee43399abecd14260f7945bbb0b83ecf004182a08eb7319  harness/native_core.py
b222a765443b73d6c66ff67b2bbcc77cdec809b7c74cd48761ae0792c7845ee9  harness/podman_discovery.py
398f7e6cda1ecc9c953a61621ec68022cbb8d90d086f33ede8258d0495bdb011  internal/guard/podman_journal_acceptance_test.go
75ed36eff36653fb383183ff681492cfc3d7392270f70385973a249db6c5f477  internal/guard/podman_journal_model.go
8e7105e0991fb8c54d3f4b64c7f9e8683f7bb8d19ab9bc1a504cff30ce50ce54  internal/guard/podman_journal_store.go
6600981105b3a90d2849ee3c47e231942f85045231a4c698847e86d7942b0ecd  internal/guard/podman_native_start_lifetime_test.go
15c8a1f05620e27be84e6f61877112f6ced016bcfd031a19fbac4ba5a984f6b8  internal/guard/podman_native_start_test.go
5564ef583d0f2e73f34391932965e4b97584dc3d26426f2b61dc6e06db1624d8  internal/guard/podman_operations_acceptance_test.go
0c3873ddd86dd645872f838fc0ec57bd644395fb8e9efebbbae303c101cde1c2  internal/guard/testdata/podman-v2-legacy-4c772ad.jsonl
092d1f2f5d6e6ff2a53c9c1b8621c8e3474d433be0f7b2176ebe9b44d97b4f7a  internal/guard/testdata/podman-v2-legacy-generator.go.txt
aabd12c0a6b53c123ac92691fab5460156a2b082ce654938e254e6d4de74195a  internal/guard/testdata/podman-v2-legacy-provenance.json
5987ee74731fe17dcfee334426a3754874ac564c51f44330dd7a66ffb6345440  docs/design/PODMAN_V2_FORMAT.md
```

Context hashes:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
```

## Preserved reviewer sources and results (SHA-256)

```text
d7f7e0c5cdc7ae64886abe1480b83b31cd1bfc26e9152526864f8cd7338ed061  /workspace/scratch/anv-native-start-review-tests.log
2d70e9976061dcdad3dbdad80c0167279e7dc6f604a336599f36843600f7e435  /workspace/scratch/anv-native-start-review-final-tests.log
63b8e7b47371e7c8cea8d1d23389993c69ee5648018b63d4821a1e0efecebc0b  /workspace/scratch/anv-native-start-review-getter-poison-tests.log
ba8532a53030a67c5c5bc94b7c2dbbb04a9e87212464ca76d495ae73c44f40ba  /workspace/scratch/anv-native-start-review-legacy-controls.json
a74ac5e7366ac720afaaacbf161ff234ad38332c166d6f146ff281f2206540fa  /workspace/scratch/anv-native-start-review-compile.json
49466f3d461635cfa951ba89aef89aab2a2767b1a38428ed371b6520e69e272a  /workspace/scratch/anv-native-start-review-final-compile.json
072ccc16dd0538e7f1ed1e5c45a56218c042dcf2e62496483e8524431d17eb93  /workspace/scratch/anv-native-start-review-poison-control.log
5ce3de0044fe92ebc3ee6e7d3b790ff0ba1f37f0fad48c74c575e1e16b46aabe  /workspace/scratch/anv-native-start-review-harness-controls.py
e0bc1d760e9c076be27adbc2a0eb297e54515931b1ade0e49f60780ae7c8f4bf  /workspace/scratch/anv-native-start-review-harness-controls.log
3c9f86228e384dc9f5024162abe3fe16d480b8fce6e0b82b25c8b4d345cdc572  /workspace/scratch/anv-native-start-review-hrhk9dgi/internal/guard/reviewer_native_fixture_test.go
6901b36b4d23a2cefd6b3f16ca0bba3a0a07082e1b817b794c774425bc926c98  /workspace/scratch/anv-native-start-review-hrhk9dgi/internal/guard/reviewer_native_poison_test.go
7c7f6114dcdafa3b0c9b93e2699038eb28ecc86e8d66564ecd5d7aa3105a0f02  /workspace/scratch/anv-native-start-old-reader-0dziu4dy/internal/guard/reviewer_old_generator_test.go
70f8de320a726651a9397afcb8a68e97f915457627bc7c3aa3bdceb4e898b33c  /workspace/scratch/anv-native-start-old-reader-0dziu4dy/internal/guard/reviewer_new_rejection_test.go
c5470d5ccf6a1e97d0dc091b1df23b2276ba8a8b550cbddb452597cad824231c  /workspace/scratch/anv-native-start-review-native-envelope.json
0c3873ddd86dd645872f838fc0ec57bd644395fb8e9efebbbae303c101cde1c2  /workspace/scratch/anv-native-start-review-regenerated-legacy.jsonl
```

Initial/final/pre-correction source manifests: `/workspace/scratch/anv-native-start-review-manifest.json`. Earlier native/provider evidence is not replaced or expanded by this report. Actual new captured-locator/native-matrix runs and remaining provider/VM/online/full-product gates stay separate.

Final committed-source correspondence was checked at `35e5c90ac0c47781b63686ce2f0dd91a8147b11a`; it does not imply that actual new native/provider CI has passed. Parent-reported full make verify is separate from the reviewer commands recorded above.

## Documentation-only qualification-status follow-up

At HEAD `35e5c90ac0c47781b63686ce2f0dd91a8147b11a`, read the limited leading progress updates in HANDOFF.md, docs/control/FINAL_REPORT.md and PROGRESS.md, the PODMAN_V2_FORMAT qualification-status change, the NATIVE_RETIREMENT legacy/new-record paragraph, and the four evidence-only .gitattributes additions. The wording is consistent with the reviewed implementation and its bounded scope. In particular it preserves the retrospective/synthetic prefix and `provider_order_qualified=false`, distinguishes captured-locator storage from ordered provider journaling, and grants no action barrier, recovery or public Work authority. Legacy parent-only histories remain permanently ineligible and are not upgraded or recaptured. Full release stays BLOCKED and all80 complete-scope cells remain pending. The new attributes only preserve bytes/whitespace handling for named evidence artifacts; they do not alter product code or the pinned legacy fixture rule.

The qualification-status text now cites parent-reported repeated actual native/backend/Docker/artifact results in087/088. This documentation-only follow-up checks scope consistency; it does not independently review or certify those runtime results. The earlier pending-CI statements above remain the historical review checkpoint. No implementation tests or native/provider executions were repeated. Current implementation/test/harness bytes were checked against the operative35e5c90 manifest and remain unchanged. Earlier source/document hashes remain historical for their snapshots; the operative documentation hashes for this follow-up are:

```text
48cd18ecf763672a3e775a3107423026953b7aeefbbb361c7c49d53345dc2f18  HANDOFF.md
7c47cefc747f82fac7552b497d1484212d70b2ca18dd8398c4407ccd8bebe1cd  docs/control/FINAL_REPORT.md
16b184372afeeecab57afd41c0db0097dcb1a5ab757d1f71382545c663e658a2  PROGRESS.md
6e77de6d4a37b35efbb40d4a2e307bf51409ce53a9202ad579c0e3d6de2c70ac  docs/design/PODMAN_V2_FORMAT.md
f0ba6a6324e322e12d450dd830fd1f8f2fff51d513f7a640a153318e75c2943e  docs/design/NATIVE_RETIREMENT.md
581b47952b62ba3e23210442478318e74a7269613492135bf43d64406a9676c3  .gitattributes
```

Doc-only manifest: `/workspace/scratch/anv-native-start-doc-followup-hashes.json`. No implementation or runtime-qualification scope is expanded.
