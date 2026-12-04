# 120 independent manual changes implementation review: final verification

Read-only source review of the uncommitted increment over `02c6ca69cf08c45ff34275d41ad89cda2b867940`, with source copied before testing. Final snapshot: `/workspace/scratch/anv-security-120-verified-j5eioh63`. All scoped shared-source hashes still matched after the tests. Only scratch files were written. No daemon, network, privileged operation, credentials, deployment, shared edits or delegation were used. Git repositories and Unix socket fixtures were generated synthetic inputs.

## Result and remediations

No unresolved concrete finding remains in this bounded manual plan/patch/export implementation review. The original findings and failing controls are preserved separately in `/workspace/scratch/anv-security-120-manual-initial-findings-02c6ca6.md` (SHA2567b7593550eabb50dea65b7fe3064aec5f4c893f515309f3768ed7e346e846434).

- **F1 Medium, fixed/verified:** new commands previously discarded context, so both plan and patch published under an already-cancelled run. Context now reaches runChanges and ExportChangesContext; cancellation is checked at entry, between directory/candidate reads, after rendering and before exclusive output creation. Both original independent cancelled-context controls now refuse without creating output; the product regressions also exercise legacy and signed variants. The convenience Go ExportChanges wrapper deliberately uses Background. These are observation checkpoints, not interruption of every ongoing native I/O, an atomic live-filesystem snapshot or retroactive removal after the exclusive-creation commit point.
- **F2 Low, fixed/verified including residual prefix:** root case variants of reserved manifest/attestation names previously gained create authority. The first fix rejected whole-name aliases but still allowed `ANV-MANIFEST.json/child` and case variants as directories; the preserved middle-snapshot control reproduced all3 prefix cases. The final predicate reserves the first component case-insensitively, for the full baseline/create union. The original3 alias controls and residual3 prefix controls now all pass. V1/V2 schemas remain unchanged.

## Scope conclusions

The canonical64KiB plan binds the exact snapshot fingerprint, explicit text-100644 convention, sorted create/delete permissions and the128-path union. Component-trie checks reject shared-parent case aliases and file/directory conflicts. Missing map keys, empty-present content and an all-authorized-deleted result are distinct. Only validated UTF8/LF text candidates feed the patch, with1MiB per file and16MiB final candidate data. Empty-file operations use Git extended headers; these declare the documented mode convention, not an observation or enforcement of original executable bits.

The manual intake uses a closed candidate/ancestor tree and bounded ReadDir(declared children+1), checks the final EOF, closes each directory, and compares opened/named identities. It does not reuse the legacy unbounded WalkDir. Raw candidate/ancestor Lstat is the only absence source; permission/IO/type/link/socket and later secure-read failures are refusals. Regular candidate reads retain existing nofollow/single-link/text/inert-.anv checks. Owner-copy quiescence remains a prerequisite; this is sequential manual input, not frozen sandbox absence authority.

CLI signed variants retain independent public authority and unchanged V2 projection checks; plan and baseline reload against retained owner digests precede exclusive patch creation. New commands do not accept/read unlock keys or apply changes to source. The Git fixture now removes inherited GIT_* variables and disables external config/hooks before its synthetic interoperability checks. Native harness assertions require actual link/socket subcase PASS markers rather than allowing skipped subcases to stand for them.

Unchanged stage.go, guard/work.go and backend.go match the committed baseline bytes. This increment adds no Work create/delete, Engine path observations, helper container, mount, auth, environment, network, Podman selection or recovery authority.

## Commands and observed evidence

Offline Go1.27.4 linux/amd64, inherited ANV_*/GIT_* removed, GOPROXY/GOSUMDB off, GOTOOLCHAIN local, GOENV/GOWORK off, CGO_ENABLED1, system/global Git configuration excluded. No unrelated suites were run.

- Initial copied source: the original cancellation and reserved-name controls fail (0.067s and0.096s), while focused product stage/CLI groups pass (1.995s and1.132s).
- Middle copied source: both original controls pass; residual reserved-prefix control fails specifically on3 admissions (0.022s). This intermediate history is retained without overwriting the initial report.
- Final: `go test -race -count=1 -v ./internal/stage -run '^Test(Reviewed|SecurityReviewedReserved)'` PASS,1.935s. Includes canonical/authority/path checks, present-empty/all-deleted semantics, exact synthetic Git tree roundtrip, unchanged original source, real local link/socket refusal and all6 independent alias/prefix controls.
- Final: `go test -race -count=1 -v ./cmd/anv -run '^Test(ReviewedChangesCLIManualAndProjection|SecurityReviewedCancelledPublication)$'` PASS,1.082s. Includes signed/legacy authority, exclusive output, no key consumption/acceptance and cancelled plan/export controls.

Full source/control/log hash manifest: `/workspace/scratch/anv-security-120-manual-final-evidence-02c6ca6.json`. Tests, raw before/after logs and exact source snapshots are retained there. Passing local tests does not attest another OS, reparse behavior on Windows, native packages, live mutable trees, online agents, Engine absence or sandbox create/delete. Six actual native qualifications, full CI and the full completion contract remain separate mandatory work.

## Exact final source hashes

| File | SHA256 |
| --- | --- |
| `internal/stage/changes.go` | `6b964003d341f123c550890cec44d8c563c95bfedcfbb22f367315aaa176be9e` |
| `internal/stage/changes_test.go` | `159d28349604d35500da3d0bbdb7df9cb5c23b3085ca11bd8f1a2c5670a5a550` |
| `internal/stage/changes_unix_test.go` | `c13a39da49997174343ada4d4add08bf957310c1ece1dd7173933657571921a9` |
| `internal/stage/stage.go` | `933f221fed9fc2c7560d946cb7fbdecd40d048f40cd07ec44cfac6124015dbf4` |
| `cmd/anv/changes.go` | `c2595fd2ca372416f646312f73d50efbd6fb0003fda409e9f59112ce410c8433` |
| `cmd/anv/changes_test.go` | `2e456fbd72e14e6d5782c62d5c23c13084f37fe9177b0b1d5212abe39db9618b` |
| `cmd/anv/main.go` | `aff28f602708a466da09e4d7832041ad58e78c6d581adf5c4963b17c61be3f9f` |
| `harness/native_core.py` | `7123ee6c6702659c96cd43aaeabbcfeb4b6f295b022c56a56f839bb3802518a7` |
| `docs/design/REVIEWED_TEXT_CHANGES.md` | `c7367078dfb254200ad889e6cdbbd34a090009cb4fb328376eec3fbb9d3984f4` |
| `internal/guard/work.go` | `7c5001bd6979252d12ab00369245d2d48469fc8d3fde79fa5b4a8427ec4b363a` |
| `internal/guard/backend.go` | `5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030` |
