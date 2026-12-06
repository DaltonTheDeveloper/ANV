# 120 manual changes review: initial findings

Read-only review of the uncommitted manual-change increment over `02c6ca69cf08c45ff34275d41ad89cda2b867940`. Snapshot `/workspace/scratch/anv-security-120-manual-t8v6j8gz` was copied before tests. No shared product edit, daemon, credential retrieval, privileged operation or network was used; fixture Git repositories and Unix sockets are synthetic and local. This initial report records two confirmed findings before remediation. It does not certify the implementation, six native platforms or any sandbox change-mode admission. Final remediation verification must be separate/source-pinned.

## F1 — Medium: cancelled commands still publish

`run` passes its context through most runtime work, but the new dispatch calls `runChanges(args,out)` with no context. Both new plan creation and manual export can publish from an already-cancelled context. Scratch control `TestSecurityReviewedCancelledPublication` calls `run` with a cancelled real context and valid synthetic inputs; both subtests return nil and create their designated output. This is an unambiguous preexisting-cancellation failure, rather than a theoretical cancellation race after publication.

Required fix: pass the context into this new route, refuse cancellation at entry and immediately before exclusive publication, and add sensible intake/revalidation checkpoints. Preserve owner-controlled quiescent-copy limits; do not imply a checkpoint can make synchronous native reads or concurrent cancellation fully atomic. A cancellation already observed before publication must not create a usable plan/patch.

## F2 — Low: reserved metadata aliases gain creation authority

`portableChangePath` relies on legacy valid(p), whose reserved-name comparison is case-sensitive. The new portable mode therefore accepts root `anv-manifest.json`, `ANV-manifest.JSON` and `anv-projection.SIG` even though their reserved canonical spellings refuse. Scratch `TestSecurityReviewedReservedAliases` reproduces all three through NewChangePlan. This conflicts with the proposed reserved-path/platform-alias contract. The route still only emits a manual patch, so this is not reported as direct host overwrite or secret exposure.

Required fix: apply case-insensitive reserved root manifest/attestation exclusions within the new portable path policy, covering selected baseline and create permissions while leaving the V1/V2 formats unchanged. Keep exact root .anv as the inert existing-only exception.

## Other reviewed behavior

Canonical plan bytes bind the exact immutable snapshot fingerprint, explicit normalized100644 convention and sorted permissions. Component-trie validation catches shared-parent case aliases and prefix conflicts. Present-empty/map membership and all-authorized deletion work separately. The closed declared-child directory reader bounds each read before collecting entries and checks opened/named identities and EOF; the legacy unbounded WalkDir is not reused here. Raw Lstat is the only absence source; a later secure-read error remains refusal. Candidates still pass existing nofollow/single-link/regular/text and inert .anv rules. Signed project routes use the separately supplied authority and revalidate baseline/plan before exclusive patch publication; unlock-key prefixes refuse. No agent/Engine/archive/network/backend path was added.

The copied local groups pass while the two independent controls fail, establishing the test gaps rather than a generally broken fixture:

- `go test -race -count=1 -v ./internal/stage -run '^TestReviewed'`: PASS,1.995 s; includes real synthetic Unix socket refusal, links, canonical/alias controls, empty/create/delete Git roundtrip and entire expected file-tree comparison.
- `go test -race -count=1 -v ./cmd/anv -run '^TestReviewedChangesCLIManualAndProjection$'`: PASS,1.132 s.
- `go test -race -count=1 -v ./internal/stage -run '^TestSecurityReviewedReservedAliases$'`: expected FAIL,0.096 s, all3 aliases accepted.
- `go test -race -count=1 -v ./cmd/anv -run '^TestSecurityReviewedCancelledPublication$'`: expected FAIL,0.067 s, both outputs created.

Used offline Go1.27.4 linux/amd64 with ANV_*/GIT_* inherited variables removed, GOPROXY/GOSUMDB off, GOTOOLCHAIN local, GOENV/GOWORK off, CGO_ENABLED1, system/global Git configuration excluded. Exact source/control/log hashes: `/workspace/scratch/anv-security-120-manual-initial-evidence-02c6ca6.json`. Original source hashes also remain at `/workspace/scratch/anv-security-120-manual-t8v6j8gz/120-initial-hashes.json`.

Limitations: no live mutable-copy atomicity, other OS/reparse qualification, online agent, sandbox create/delete, Engine absence, provider recovery/barrier or full-product gate is established. Native link subfixtures may skip when unavailable; report actual unrun membership instead of treating the parent group PASS as every-platform link proof.
