# Bounded retirement test/fixture/harness review

## Scope and disposition

Read-only independent review of uncommitted retirement snapshot tests and their managed Podman/native harness integration over baseline `869c6f8f310da61b5f1299a392ec5ec9b9793097`. Initial and final shared HEAD match. Read AGENTS.md and PLANS.md. Copied the tracked baseline plus only the in-scope modified/new sources to `/workspace/scratch/anv-retirement-review-kkcvbiwe`; all tests/builds used that isolated snapshot. No shared source edits, privileged execution, daemon/provider invocation, external network, credentials, commits, pushes or delegation. The local native process test spawns and terminates only its own synthetic sleep child and uses private temporary files.

One confirmed fixture-cleanup reporting gap was raised promptly and fixed by the author; the exact final delta was independently rechecked. No unresolved defect was confirmed within this bounded test/harness review. Core native/provenance security review is separate. Cross-compilation is not native execution. Actual managed retirement/cgroup acceptance was not run by this reviewer and remains pending CI at this review checkpoint; no full-product, Work, durable-journal, action-barrier or recovery certification follows.

## Confirmed finding and correction

Initial `retirement_linux_test.go` SHA-256 `5a6c87d5bf12cef4b48b83d803d7f218894b80b0c1944aae35544c73fb926e49` deferred `os.Remove(base/leaf/child)` without checking errors. The final replacement ancestor existed when the helper returned all true. Failure of that final deferred rmdir could leave the generated cgroup while the Go fixture and Python `exact_fixture_cleanup` still passed, because the separate native control tree is not reconciled by Python's provider cleanup. This was established by source control flow, without creating any cgroup or faulting the host.

Refreshed final sources now use a checked fallback removal that calls `t.Errorf` for every non-ENOENT error. The final replacement ancestor is explicitly removed with a fatal check before successful return. A new `exact_synthetic_tree_cleanup` fact is mandatory in Python's exact set. Any cleanup failure therefore fails the test/outer operation call; the preexisting lifecycle-pending failure barrier remains in force. The initial finding and historical hashes remain preserved in the JSON manifest. No broader deletion path was found: only exclusively created generated directories are rmdir'd, and only the directly spawned child is killed/joined. There is no recursive cgroup scan, cgroup.kill or foreign PID selection.

## Coverage and claim checks

- Common tests exercise canonical JSON/duplicate/unknown/null/bounds rejection; CID/PID/start-tick/path/depth/native metadata validation; live/zombie/dead/reused birth parsing; recursive populated/frozen event parsing; and exact visible proc mapping including hidepid and duplicate-mapping refusals. All three common PASS markers are required by native_core.py on every native platform.
- The Linux native test checks its own known live and terminated child through actual procfs, then private temporary no-follow/escape, held-versus-replaced native identity, wrong-filesystem and wrong-metadata-filesystem negatives. Only Linux requires this PASS marker. Non-Linux native implementations refuse and their fixture helper is fatal if invoked; all six target compilations succeed.
- The managed fixture captures the independently owned actual running container's original strict session locator, requires canonical roundtrip, requires running+populated to refuse a retirement claim, and tests changed binding/native locator identities. These metadata-tampering controls are distinct from actual native replacement controls.
- The positive actual-container observation follows the existing error-free normally acknowledged exact-CID DELETE after live controller data handles close. It cannot qualify failed/lost replies, delayed mutations or unknown creates. The separate synthetic tree deliberately has empty direct membership with one own sleep descendant; it must remain populated, then become empty after that child is killed/joined, support exact final-leaf absence, and refuse replaced leaf or absent/replaced ancestry. The fixture and JSON classify this tree separately from a strict captured-container locator.
- Python requires the exact14 aggregate facts, eight V2 intent-only metadata facts, matching actual CID/first measured init/transaction and nonzero mount ID, live-negative/retired-positive observations, seven changed-identity refusals, eight separate-tree controls, false action-barrier/cleanup-authority/workspace-admission, and existing exact lifecycle cleanup/unknown-create conditions. A failed test call preserves the original unresolved/failed lifecycle status even if administrator cleanup later succeeds.
- `docs/design/NATIVE_RETIREMENT.md` accurately limits the component to sequential read-only snapshots, no serialized provenance/antirollback, and no admission/deletion/durability/late-action authority. Call-site search shows capture/observe used only by their definitions and tests/acceptance fixture. V1 Docker and common production Work/recovery paths are not integrated.

## Independent commands and results

Toolchain: `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Every test/build subprocess removed inherited `ANV_*` variables and set `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`. Local race tests used `CGO_ENABLED=1`; cross-compilation used `CGO_ENABLED=0` and each exact GOOS/GOARCH. All commands ran in the isolated snapshot.

1. `go test -race -count=5 -v ./internal/guard -run '^TestRetirement'` — PASS, exit0,1.129s. Initial snapshot, all common controls and the native own-child/no-follow control ran five times. This does not run the managed cgroup fixture.
2. For each `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`: `go build ./...` and `go test -c -o review-builds/TARGET ./internal/guard` — all12 commands PASS, exit0. This checks application and complete guard test compilation, including build-tag stubs. Darwin CGO/keychain/native behavior is not qualified by these CGO-disabled cross-builds.
3. After the cleanup fix: `go test -race -count=1 -v ./internal/guard -run '^Test(Retirement|RetainedCustody|PodmanOperation|PodmanDelayedCreate|PodmanImageAndWorkspaceProfileVariants|V2Journal)'` — PASS, exit0,5.605s. This adds relevant custody/operation/V2 metadata regressions without invoking the privileged acceptance fixture.
4. After the cleanup fix, Linux amd64 and arm64 guard test binaries recompiled successfully (both exit0); only the Linux test file and Python harness had changed, so the other four target sources/builds remain applicable. Python `ast.parse` passes for both final harness sources.
5. `python3 /workspace/scratch/anv-retirement-review-harness-controls.py` — PASS. Extracted the11 real retirement assertions from the final harness AST and executed only those assertions against safe synthetic dictionaries. A positive control passes;13 negatives reject missing/false final cleanup, false descendant/refusal facts, populated/not-retired post-delete facts, a retired running claim, action-barrier/cleanup-authority claims, changed transaction/CID/init and zero mount ID. No harness main/provider operation is executed by this control.

## Final source manifest (SHA-256)

```text
0e5ae1535a6f7a9d5210033e62c8892b87f367e751c04e965734c60125531077  harness/native_core.py
bcbf41eb2590d6b2aa090d09e07744043ffe4ba81caded5f1890b86f380e8b9e  harness/podman_discovery.py
70ac0c3ea12f5e01d81625e4e7f12f1e8eb0606fdad467fac3968e24a7d1261f  internal/guard/podman_operations_acceptance_test.go
fd7a4e09badfe7098d051417967d12e8ae74c2d28595386ad823c525cb48cdb1  internal/guard/retirement.go
6286a5c215c18d38097b94d06600787a9c00767cc7bee7cee4fe57cd01d29fea  internal/guard/retirement_linux.go
e086779e3c245839f5a2b4681ad53744e93de09379896c30a50d40704b40bc7d  internal/guard/retirement_linux_test.go
782c6d40528084e3479aa38ae50412ab7d72addf5f23f8cf9874c0ba75761d4b  internal/guard/retirement_other.go
4499530205e525b36c47e34647e5935435c75da6eb53666e967200e0334b7102  internal/guard/retirement_other_test.go
cdb676cedeb562b3a585e46dec2a26746e0e58648ac0c5f41ad9a73a34ad99c4  internal/guard/retirement_test.go
```

Context hashes:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
3fe3a9e1be9cefef6fc7977c89e1a6b3d2298e18588461a73f7da6f13d958219  docs/design/NATIVE_RETIREMENT.md
```

## Preserved evidence (SHA-256)

```text
16b3006d7d5ec1ab564e89bffcfdffbf4e7ca413167d5350a5e0c4b92abc6920  /workspace/scratch/anv-retirement-review-tests.log
f08f9dd05a866cab6d27dff31595d05045022973bd409a1397851b39fe9a0f78  /workspace/scratch/anv-retirement-review-cross-compile.json
450e42567f9f984d596c9b41c832d107e8b07d7955b761c52ba1580959b985bc  /workspace/scratch/anv-retirement-review-final-tests.log
d3c2fc9ec5a2731ed09d6e86fe612515c4489a436d24dbd136a8b036972a6824  /workspace/scratch/anv-retirement-review-final-compile.json
67f1b9c5bc37354fd56e0195aa96c5bd649e25f4eec3ec324d4287778f594b47  /workspace/scratch/anv-retirement-review-harness-controls.py
0264ece3cc23ec3475058398df96e18dd7305b3a2c275d6fb2d1972ed10022b5  /workspace/scratch/anv-retirement-review-harness-controls.log
```

Full initial/final source and evidence manifest: `/workspace/scratch/anv-retirement-review-manifest.json`. No actual privileged provider/native-matrix result is asserted by this report.

## Final runtime-negative fixture strengthening

The author subsequently changed the acceptance fixture's root/ancestor/leaf inode mutations from increment to XOR bit62 and requires every changed locator to remain structurally valid before invoking `observeRetirement`. Reviewed this narrow delta and refreshed only the acceptance source. The explicit validity assertion prevents duplicate-native-ID or malformed-locator rejection from substituting for a fresh binding/native identity refusal. No defect was found in this strengthening. Previous acceptance source SHA-256 `7d715eb13cb7088de057dfc90ed3bfcdfe9e2d1ba2b924fc088b7b0f20025cd7` remains preserved as the initial manifest snapshot; the operative table above is updated to final SHA `70ac0c3ea12f5e01d81625e4e7f12f1e8eb0606fdad467fac3968e24a7d1261f`.

Recompiled final guard test binaries with the same `go test -c` command/environment for all six targets after this last acceptance-only edit: all six PASS, exit0. The already passing local race controls are unchanged by this edit; this privileged acceptance fixture still was not executed locally. Final source hashes match the shared tree. Additional compile log SHA-256:

```text
b4fa8d048fa7aeba16d5b4658321b4c5dce340e03c509371e5b3f3450e14a63e  /workspace/scratch/anv-retirement-review-identity-control-compile.json
```

## Failed managed attempts and canonical image-binding correction

Follow-up baseline `4d22ca946de64b7b42ff672148edb1ad97443f61`, with two uncommitted deltas reviewed in a fresh isolated `/workspace/scratch/anv-retirement-image-review-m2newkcp` snapshot. The original snapshot, source manifests, cleanup finding/fix and test logs above remain unchanged. Inspected the constructor and binding validators: `newPodmanLifecycle` strictly accepts canonical `sha256:64lowerhex` input then deliberately stores the bare64 digest for Podman API inspection. The original capture passed this bare digest to `makeV2Binding`, whose unchanged strict `v2Binding.valid` requires the canonical prefix. This mismatch alone is sufficient to refuse a valid capture at its binding bracket. It was missed by the earlier local tests because actual service capture was not executed by them.

The correction forms `image := "sha256:" + w.image` once and uses it in both capture binding brackets. The constructor/API representation and strict binding/image validators remain unchanged; invalid or double-prefixed state is not normalized permissively. The added refusal message is constant and contains no runtime/project data. The final harness requires `locator.binding.image == 'sha256:'+image`, tying the captured canonical image to the actual image built by the controlled fixture. No mutation, endpoint selection, cleanup or serialized authority is introduced by this delta. No unresolved defect was confirmed in these two changes.

Independently read and digest-verified all four ZIPs indexed by `/workspace/scratch/anv-retirement-4d22ca9-failed-downloads.json`. Run46832527496's amd64/arm64 managed reports identify source `4d22ca946de64b7b42ff672148edb1ad97443f61`; run46832537221's reports identify `2263d3ad7d1222ae7826e976c3b3076479bfbe44`. Every managed report remains `qualification_pass=false`, lifecycle exit1, and logs `capture actual live retirement locator guard refused` before a locator observation. Their generic message does not identify the exact internal return point or establish that no other native blocker remains. Non-managed discovery passing in the same bundles does not turn managed retirement acceptance into a pass. Exact artifact/source/report digests and failure lines are retained in the independent summary JSON below. No failed run is replaced or reclassified by this correction.

Added an isolated reviewer component control exercising the real constructor and unchanged binding validator: canonical input stores exact bare digest, bare digest is invalid as a V2 image, one prefix restores the exact immutable canonical ID, and bare/double-prefixed/uppercase/short/nonhex/empty inputs are refused. Ran with Go1.27.4 linux/amd64 and inherited `ANV_*` cleared:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1 /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^Test(Retirement.*|ReviewRetirementImageRepresentation|PodmanImageAndWorkspaceProfileVariants)$'
```

PASS, exit0,1.083s, including all retirement common/native-own-child controls, image profile variant and the reviewer representation control. This is a constructor/validator reproduction and static check of the two capture call arguments; it does not execute `captureRetirement` against a service.

`python3 /workspace/scratch/anv-retirement-image-harness-controls.py` PASSes the final harness's12 extracted retirement assertions for the positive synthetic envelope and rejects18 negatives: the prior13 plus missing, bare, changed, doubled-prefix and empty image bindings. Final Python AST parsing passes. No privileged cgroup/provider execution or renewed six-native runtime qualification was performed; actual managed retry is still required.

Operative follow-up source SHA-256 (the earlier main table remains historical for its reviewed snapshot):

```text
73d2e3456e070e3f79a723e1ab760f36ff16332dffcc58a935eaae8a2f20f465  internal/guard/retirement.go
a2315884aa2f8cf86c171327201178bcc348290b46e0eb0f20f08b2547c49da8  harness/podman_discovery.py
```

Follow-up evidence SHA-256:

```text
67533a62a8d3852be1c53c90b2a943951147c4741c43fd843ee82562170c3fd3  /workspace/scratch/anv-retirement-image-review-m2newkcp/internal/guard/reviewer_retirement_image_test.go
d25b55e6eea00f0b501d482113558acef198744d2bcce9a46804409412275fb1  /workspace/scratch/anv-retirement-image-review-tests.log
6cda270597381dfef4c8d4377caa650f8897fc92847b620d648bb95d13f5c0b7  /workspace/scratch/anv-retirement-image-harness-controls.py
49721e1ecc9fbe055c2b768a029d7d05b195d46d47ccb6f18164163041766ea3  /workspace/scratch/anv-retirement-image-harness-controls.log
6c525f9b0b34895ca5b0847bee26e36821651e7f882ecffc9f4aee34a5dcf74f  /workspace/scratch/anv-retirement-4d22ca9-failed-downloads.json
4bb032727acbd54a05da56fe684b1aa498567964e685f74d14a38676825eb4ef  /workspace/scratch/anv-retirement-image-failed-evidence-summary.json
```

Follow-up manifest: `/workspace/scratch/anv-retirement-image-followup-manifest.json`. No native/VM/Work/journal/recovery/action-barrier or full-product claim is added.

The author committed during this follow-up. Final shared HEAD is `153258cc4b9e4dd8d4cd156589aadfcf32e2675c`; both operative reviewed source hashes still match exactly. This records source correspondence only, not actual qualification of that commit.
