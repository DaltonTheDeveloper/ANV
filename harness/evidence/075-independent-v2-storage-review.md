# Bounded V2 metadata storage implementation review

Review began over baseline `a6851e9e1302055e8ab542f1374e993012106ee8`; final inspected source is now committed at `6fa7850b837906a44ffe18bef4e8a16e48d3dd70`. Exact final hashes below match the isolated snapshot `/workspace/scratch/anv-v2-store-review-74joa76f`. The snapshot came from the baseline archive with only the in-scope draft files copied, then refreshed for the final test/fixture/driver/docs additions. Reviewer-only tests were written solely in that copy. No shared source edit, commit, push or delegation was performed by the reviewer.

## Result and scope

**No confirmed correctness or security-boundary defect found within this bounded metadata-only increment.** This is not actual journaled provider ordering, Podman recovery deletion, Work/source/auth admission, portable Podman or final full-product verification.

Reviewed the five model/store/binding files, all new `podman_journal` tests, the managed intent-only fixture and its call site, native marker additions and PODMAN_V2_FORMAT.md. Read the final early storage review and the relevant existing V1/private storage interfaces. No provider/service fixture, daemon, network or privileged operation was executed.

## Reviewed properties

- The common create-only empty `TX.lease` is the atomic V1/V2 same-transaction reservation. The V2 intent/record family remains distinct and does not reinterpret V1 missing/version-invalid state. Family detection folds case and then requires exact canonical spellings; mixed, unknown, poison, holey or noncanonical sets refuse. The concurrent V1/V2 test produced one winner and refused cross-version authority.
- Canonical fixed records bind the independently supplied typed service/boot/profile/graph/image/transaction envelope, runtime root/marker/common lease identities, actual record self-identity, sequence and previous file/hash. Opened objects must be private, single-link and no-follow; canonical byte equality rejects missing/null/duplicate/unknown/type-invalid/trailing representations. All prior records are reread and compared before state advances. The last added revalidation fault physically corrupts an old record after the new record closes, and the writer refuses/poisons without advancement.
- The model separates candidate from acknowledged CID. Candidate-only and unknown allocation/first-live-custody windows cannot enter modeled cleanup or completion. Only start ACK carries the validated parent stamp claim. Pending known-CID exec/pause/unpause/remove can enter the separate modeled teardown path. Reopening mechanically sets cleanup-only mode; no event/caller file can turn it back into an original live writer or resume allocation/execution.
- Publication exclusively creates the fixed record name, captures native identity, writes exact bounded bytes, checks file privacy, syncs and closes the file, applies the directory barrier and replays the whole prefix before advancing memory. Validation/publication faults permanently poison the original writer and retain partial records. The poison suffix is deliberately best effort. A mere recovered-mode or known budget refusal is nonwriting and preserves otherwise valid cleanup capability.
- Bounds are explicit:4096bytes per record,128records and4096entries per root scan. Begin/ACK pairs retain five final teardown/absence/done slots. The reserve works for full histories and a crash with pending exec at the boundary. The documented global root cap may still block loading/cleanup; there is no silent pruning or guaranteed teardown under exhausted/unavailable storage.
- Real binding construction is restricted to the already validated native rootful Linux API, current observer/service mapping and bounded canonical native procfs boot epoch, checked around construction. Non-Linux real epoch binding refuses. The portable model/storage tests intentionally use synthetic structurally valid bindings; those are not an override for real service admission. The service digest/record contents are inert metadata until a future caller independently refreshes actual binding and provider/native facts.
- The managed fixture uses a different metadata transaction and stores only an intent. It checks actual binding construction, lease/V1 reservation/version/changed-epoch expectation refusal and cleanup-only reopen without publishing record001. Its eight metadata facts and the aggregate12 checks are separately asserted. It submits no resource request for that metadata transaction and makes no journaled provider-ordering claim. The native driver labels its ten common V2 controls and Linux epoch control as metadata proof.

## Independent validation

Toolchain: `/workspace/scratch/toolchain/go/bin/go` (Go1.27.4 linux/amd64). In the isolated snapshot, with real service/helper environments blank:

```sh
env GOTOOLCHAIN=local GOPROXY=off ANV_V2_PRIVATE_TEST_HELPER= ANV_V2_PRIVATE_TEST_STATE= ANV_PODMAN_SERVICE_PROFILE= ANV_JOURNAL_LEASE_CHILD= /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^Test(V2Journal|ReviewV2|Journal)'
```

**PASS**, exit0,7.880s. Covers new V2 canonical/private/custody/state/publication faults; V1/V2 concurrent reservation; native self-process death/lease release and retained unknown state; root/marker/lease replacement and explicit valid-tail limit; record/root budgets; pending known-CID cleanup-only states; Linux procfs epoch; and existing V1 journal regressions. The standalone V1 child helper skips in the parent while its actual native lease/process-death test executes.

Two scratch-only reviewer controls also passed in this run:

1. A start-ACK is fully written, injected Sync fails, and the original private root is temporarily renamed so poison cannot be published. Original memory remains unadvanced and poisoned. Restoring that same native root exposes the complete readable ACK prefix; fresh loading remains cleanup-only, refuses exec without poisoning valid cleanup, and permits only synthetic modeled teardown. This is not a power-loss experiment or proof Sync succeeded.
2. Crash/reopen with pending exec at sequence122 retains five cleanup records and finishes at127 records. This independently covers the interrupted pair edge in addition to the product's fully consumed128-record completion case.

After the sole final test-only addition, refreshed that file and reran:

```sh
env GOTOOLCHAIN=local GOPROXY=off ANV_PODMAN_SERVICE_PROFILE= /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^TestV2JournalPublicationFailuresPermanentlyPoison$'
```

**PASS**, exit0,1.110s, including the new whole-old-prefix revalidation subcase. Production model/store/binding bytes did not change between these runs. Both changed Python drivers passed `ast.parse` without execution. Final shared/snapshot hashes match and `git diff --check` exited0. Sources and complete independent logs are retained at the paths hashed below.

## Limits and remaining gates

These records represent ordered claims; the append API does not establish an actual provider receipt, native parent observation, absence or deletion authority. A future reviewed integration must commit started before request submission and ACK only after the required error-free request-bound/native proof. No provider call, recovery, Work/CLI, source/auth or V1 trusted-plan selection is connected here.

Native self-IDs/hash chains are not malicious-root, inode/FileID-reuse, clone/snapshot or highest-tail antirollback proof. A shorter consistent prefix can reopen only for cleanup; actual resource authority must be freshly checked later. Best-effort poison cannot guarantee a durable tombstone when storage fails, and readable ACK bytes after failed Sync do not prove prior durability. Native file flush/process-death tests do not establish power-loss safety; Windows directory-publication semantics remain explicitly distinct from POSIX fsync.

The real bound-intent managed fixture was inspected but not executed by this reviewer. Actual new-scope native amd64/arm64 and six-native results are separate pending evidence at this review. Parent/data mount-cycle custody, delayed create/delete reconciliation, in-flight action quiescence, common Work, VM/WSL2/rootless, PTY/online/auth/full-patch/dependency/network/package and full-product gates are not completed by this metadata review. Existing root capacity can block cleanup exactly as documented. No auto-repair, host deletion, prune, service adoption, transaction reuse or V1 downgrade was introduced.

## Exact final SHA-256 manifest

Machine-readable copy: `/workspace/scratch/anv-v2-storage-implementation-review-a6851e9-hashes.json`.

```text
0931843a70174a2b4046619f644bb3705f3a27da8758a157bb19942526bfcd2e  internal/guard/podman_journal_acceptance_test.go
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
1ef5d81ce93d98a0744889bf2ffdbf9709bfe79e7cb76fc4240d57e03757add0  internal/guard/podman_journal_binding_linux.go
2dc9a52e71b4156ec81635dc5e54da3cf8890dbf210bdf676e637e9b9728ab72  internal/guard/podman_journal_binding_linux_test.go
2746f27d844bc998edf5e28499a747b4e730b9a533bf4e75e7f89a5515f4d2d0  internal/guard/podman_journal_binding_other.go
7cc408e1dcb97efa3383f1c36f4abceb5486a661a6e69f988dddb0f1962b664d  internal/guard/podman_journal_lifetime_test.go
d671ff530fb007846fb8682e770c895dffa565c3ad5f7493a7e131fdc3d3e2c9  internal/guard/podman_journal_model.go
71d3009991fb1a6071c86dbf519359f326ad462d4026bfaed7704663b6b7d1a3  internal/guard/podman_journal_store.go
1a55ac940b072d13f1b831a1d3bfbfb21c0eb527dd11d3bc96977c7f247bf8bc  internal/guard/podman_journal_test.go
57f33a168664662e103c70d7ea77727f094706407e773975f5b3ed831d7db98f  internal/guard/podman_operations_acceptance_test.go
bc517c10871659ed3da3edb3c98b97ee9853de8eadedc783e230cee9956bbc54  harness/native_core.py
ce0942938e2e3c4a1ce80af42fd415e2c9bbe7e6a382f097dffd255c87d24fbb  harness/podman_discovery.py
b1874c37a1d9ee3d5d6a2348fd18c2655aae08cb3aabc85578543264be3c9b4c  docs/design/PODMAN_V2_FORMAT.md
e5de7f130a580502cba23e68b682fdfb01a433e3de8af61e5ad54340355a1bb9  /workspace/scratch/anv-v2-store-review-74joa76f/internal/guard/reviewer_v2_storage_test.go
a579c3568da4321acb4cd7d9f662dab62fa70e4ea4ceac81a1487eff8702ef1a  /workspace/scratch/anv-v2-storage-review-tests.log
b2be7bf814f9945b2cfcb56ab14183dacd2607503e9040cf90db67dd23329db0  /workspace/scratch/anv-v2-storage-review-revalidation.log
```

## Windows locked-lease metadata follow-up

Reviewed the failed native Windows amd64/arm64 evidence at `6fa7850b837906a44ffe18bef4e8a16e48d3dd70` and the narrow follow-up now at `be812b5f5c61fa69d678fc0dc7537dccce36942a`. Refreshed only store/test, new Windows test and native driver in the isolated snapshot. Their final shared/snapshot hashes match. Earlier Linux review/results and failed Windows files are retained unchanged.

The supplied raw logs identify source6fa7850; both parsed test logs show generic V2 intent-constructor refusals across the new storage tests. Those messages do not identify the failed API operation or error. A competing read under the Windows mandatory byte-range lease lock is a plausible explanation, **not a confirmed root cause in this evidence**. Native diagnostics and a new Windows rerun remain required; Linux success or source inspection cannot certify the fix on either Windows architecture.

The implementation replaces only the empty lease's content read with `v2LeaseIdentity`: it opens the exact named private/single-link/no-follow file, checks handle Stat size0, private ownership/security and native identity without calling Read. `baseCurrent` independently checks the retained lease handle is private and size0 and requires named ID == held ID == intent lease ID. Thus emptiness and custody remain enforced; no lock is weakened or skipped. Marker and event contents still receive their prior bounded/canonical reads. V1, model, provider selection and security gates are unchanged.

Static Windows review checked the existing handle-based securefs metadata operations and exclusive LockFileEx range against the new test. `TestV2JournalNativeLockedLeaseMetadata` first acquires the actual native lock and requires successful exact size/identity validation. It then separately records a competing one-byte read's outcome and LockViolation classification; production metadata validation does not depend on that content read or a particular diagnostic error. The native driver requires this Windows-only test's PASS marker. It was not executed or treated as native proof in this Linux review.

Independent isolated Linux command, Go1.27.4 linux/amd64:

```sh
env GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off ANV_V2_PRIVATE_TEST_HELPER= ANV_V2_PRIVATE_TEST_STATE= ANV_PODMAN_SERVICE_PROFILE= ANV_JOURNAL_LEASE_CHILD= /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^Test(V2Journal|ReviewV2|Journal)'
```

**PASS**, exit0,9.704s, including the new `lease-data` corruption refusal, V1/V2 lease/process-death/custody/fault/capacity regressions and both scratch reviewer controls. `harness/native_core.py` passed AST syntax parsing without execution; `git diff --check` exited0. No new confirmed boundary defect found in this narrow metadata-only change. No daemon, network, privilege or shared edit was performed. There is no new Windows, provider recovery, Work/source/auth, power-loss or full-product attestation. The failed6fa7850 Windows outcomes remain failed pending actual retry evidence.

Latest operative hashes supersede only store/test/native-driver entries above and add the Windows-only test. Machine-readable follow-up manifest: `/workspace/scratch/anv-v2-storage-windows-lease-followup-hashes.json`.

```text
18a67940806e6df64e6625ff270040cc440c3a10ab3812e4c784468f3b9ab86d  internal/guard/podman_journal_store.go
0a1454c978578ff57157a31b917b4c386e20bc88813af9773f58046887fecac6  internal/guard/podman_journal_test.go
5972b1aefda7a3f643d7b1fcd1b656bb6acc44975d3fb18b489c6eb6b68e3bbc  internal/guard/podman_journal_binding_windows_test.go
053d382f9269a6ed8385dccda685f0eb5f20120d6adf5f0a7c97e2c65ad1355d  harness/native_core.py
da51c71cf04e46addd7f9c7fde66b28c1965a7bec8bd57c4ab2220ced11fcc4c  /workspace/scratch/anv-v2-first-windows-amd64.log
13b914ab02544a704f922bef5023354df557e8a6af7531e2c0fe0d0528faab45  /workspace/scratch/anv-v2-first-windows-arm64.log
53c956ff05cb815c940872d98bd0f02462c12ddf89ad3df3d5f8ff40c994ca9d  /workspace/scratch/anv-v2-first-windows-amd64-tests.txt
b4cebbda7974934d5594ff2adcfd3098c9cd0f7d023e1158fddfd63335c1b3f4  /workspace/scratch/anv-v2-first-windows-arm64-tests.txt
5fce2f4c46ed60ba58a21be646a128e8a89473d25aaa46613e3d81df6359ca8c  /workspace/scratch/anv-v2-storage-review-windows-lease-linux-tests.log
```

## Second Windows attempt and root-fixture qualification follow-up

Read both supplied native `be812b5` Windows logs and parsed test outputs. On amd64 and arm64, `TestV2JournalNativeLockedLeaseMetadata` now PASSes and explicitly records `competing_read_bytes=0 lock_violation=true` with ERROR_LOCK_VIOLATION, while metadata validation succeeds. The new V2 constructors, reservation, process-death, budget and publication controls PASS; `NativeReplacementAndTailLimits/root` remains the failing journal subcase, and each overall attempt remains failed. The controlled reproducer confirms the competing-read behavior and supplies native support for the metadata-only lease repair. It does not retroactively add missing error details to the original generic6fa7850 constructor failures.

The remaining be812 root-fixture message combined live Rename and fresh initialization, so those failed logs do not establish which operation failed. Reviewed the sole subsequent source change in `podman_journal_lifetime_test.go`, now at `d7cf2806c6e4eefcc38bd13154273a5f46bc08a2`. Metadata/model/binding/security code is unchanged from be812; the four prior Windows-follow-up source hashes were checked again and match.

The revised fixture is a bounded platform qualification, not a scope skip: live root rename is split from fresh initialization. Only Windows errors5 or32 enter the denial branch. It requires the retained target not to exist and the original journal's full native custody/prefix still to be current, then closes the original handles and requires the same owner's quiescent rename to succeed. Any unexpected error, changed custody, partial rename or quiescent failure remains fatal, and the exact observed denial is logged. If live rename succeeds, the original fresh-root/replacement refusal control still runs. A new unconditional copied-root subcase closes the original, retains it, initializes a separate private root with an independently observed different native root ID, copies the original record/common-lease bytes, and requires load refusal. Thus all targets execute a concrete changed-native-root negative, even if an OS prevents the live replacement itself. No production predicate, reservation, native-ID or privacy check was relaxed.

Updated only that file in the isolated snapshot and ran, with Go1.27.4 linux/amd64:

```sh
env GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off ANV_V2_PRIVATE_TEST_HELPER= ANV_V2_PRIVATE_TEST_STATE= ANV_PODMAN_SERVICE_PROFILE= /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^TestV2JournalNativeReplacementAndTailLimits$'
```

**PASS**, exit0,1.195s: root, copied-root, marker, lease and tail controls all executed. Final isolated/shared test hashes match; `git diff --check` exited0. Static Windows branch inspection found no test weakening or new boundary defect, but that branch was not executed by this reviewer. The revised Windows fixture needs the next actual native run; neither its live-rename diagnosis nor its native success is claimed here. Previous failed6fa7850 and be812 attempts remain retained as failed. No daemon, network, privilege or shared edit was used, and no provider/Work/recovery admission claim is added.

Latest operative test and evidence hashes (SHA-256); previous production metadata hashes remain unchanged. Manifest: `/workspace/scratch/anv-v2-storage-root-fixture-followup-hashes.json`.

```text
b1b39d7c1a33b16e8bee1eccf751a4b7c1e30af78af3c414aa4fd424b12de6f5  internal/guard/podman_journal_lifetime_test.go
eba1361682b0b4bf1d6ccc899c6e59a8a4551dbb04b4901dc31ee6deebf9ee46  /workspace/scratch/anv-v2-second-windows-amd64.log
9b1abb5d43f5904190b0c9b533f1486af48551380ed6307cf2f1d965f128c71a  /workspace/scratch/anv-v2-second-windows-amd64-tests.txt
415554a5063361883a4da10a3dd3b7b9cd93a33b983f01352ce7003a472e4532  /workspace/scratch/anv-v2-second-windows-arm64.log
d1904fb7be79e335b6e9e5e1899e9c6277409d93f0671abdbbd7fc013219f236  /workspace/scratch/anv-v2-second-windows-arm64-tests.txt
cd2c3fc3fccd2378312ab5c2c5868d47d5d0f4de90fbaf89f1ef9f4923684c59  /workspace/scratch/anv-v2-storage-review-root-fixture-linux-tests.log
```

## Operative format-document clarification

At HEAD `d7cf2806c6e4eefcc38bd13154273a5f46bc08a2`, reviewed the two additions in `docs/design/PODMAN_V2_FORMAT.md` against the implementation and fixture behavior already reviewed above. The empty-lease check is correctly described as metadata-only, retaining both named/held identities without a competing locked-handle read. The native root paragraph correctly qualifies OS prevention with unchanged custody and a successful quiescent same-owner rename, alongside the independent byte-identical copied-root refusal control. These additions are consistent with the reviewed boundary and add no admission or durability claim. No code or tests were rerun for this documentation-only follow-up.

The operative document SHA-256 is now `019657f7c98ec14a9a18365f0dcb1ea0bb99f2987e687556770b081d17c1630e`; the earlier `b1874c37a1d9ee3d5d6a2348fd18c2655aae08cb3aabc85578543264be3c9b4c` document hash remains the historical6fa snapshot. Parent-reported newer actual native/provider results belong to the separate078/079 evidence records; this addendum does not independently certify those runs. Both prior failed source histories and the local/static limits above remain intact.
