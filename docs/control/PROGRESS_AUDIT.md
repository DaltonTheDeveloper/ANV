# Progress and review brief

Updated 2026-12-02, 19:15 UTC. Prepared for an independent ChatGPT/Codex review.

Subsequent implementation update: manual change-plan and separate-copy export
commands now exist, with local race/Git/native-CLI checks and bounded independent
review120. Current source `7deb5f0` then failed the new CLI key fixture on all six
native targets; no candidate assembly was produced. Separate Docker isolation,
both PTY/backend jobs and all four publication shards passed. Local umask022
reproduces the fixture failure; the correction uses public `vault-init` and
passes local race/vet/build. Fresh native qualification remains pending; read
[the diagnosis, commands and CI links](../../harness/evidence/121-fixture-repair.md), the
[current handoff](../../HANDOFF.md) and [120 results](../../harness/evidence/120-local-verification.md).
The timestamped counts/status below describe the earlier checkpoint and are
preserved as history. Sandbox create/delete is still disabled.

Latest product source with downloaded evidence: `8d9f6d7`.
Latest evidence/handoff checkpoint before this documentation update: `27950d8`.
Branch: `feat/anv-v0.1-verification`; [draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
The goal is ACTIVE; the full-product release gate is BLOCKED. No merge, tag,
release, publication or external post is authorized.

## What actually works

| Area | Implemented and verified scope | Important limit |
| --- | --- | --- |
| CLI/vault/migration | Six native Windows/macOS/Linux AMD64/ARM64 core suites; common dotenv, private encrypted storage, retained originals, migration/archive/rotation/recovery and signed projection controls | Full native product gates include additional unfinished behavior; WSL2 and portable trusted-app injection remain incomplete |
| Offline Docker workspace | Selected-source stream edit/test/manual-patch flow; synthetic isolation, signed projection, signals and transaction recovery tests | Native Linux Docker only; existing selected text paths |
| Interactive Docker workspace | All 16 dedicated AMD64/ARM64 PTY cases pass: input/resize/interrupt/subprocess, legacy/signed edit/test/patch, actual signed runtime-state use, cancellation/error/EOF/unsafe-output refusal, exact terminal restoration and cleanup | Guest completion stays unverified; actual detach returns an error/no patch; successful portable detach export is unqualified |
| Native development artifacts | Six native build pairs, exact source archives and assembly checked; two extra clean local Linux AMD64 builds match CI | PTY used a development recipe with different bytes from packaged candidates; candidate-byte PTY acceptance and final packages remain pending |
| Podman | Internal service, custody, protocol, journal-model, finite-exec/archive and scoped publication components have recorded native tests | Public Podman coding workflow/recovery/auth/online admission remains disabled |

Evidence: [actual PTY results](../../harness/evidence/117-native-pty-summary.md),
[artifact proof/replay](../../harness/evidence/118-verification.md),
[full gate](../../RELEASE_GATE.json), [mandatory contract](../../harness/COMPLETION_CONTRACT.json).
All 80 full-product cells remain pending because each cell aggregates requirements
beyond these component results. This is not a claim that no code works, or that
the full product is nearly complete.

## Historical CI, without inflating the claim

At `8d9f6d7`, all six native jobs/assembly, both unit/source-scan jobs, full Docker
isolation, two backend jobs and four publication shards passed. Full-product
completion failed for the 80 unfinished requirements. Fifteen downloaded ZIPs,
source/checksum/build pairs, 32 publication cases and 16 PTY cases were verified;
standalone offline replay also passed.

At `27950d8`, as of the timestamp above, the repeat six-native jobs/assembly,
unit/source-scan jobs, Docker isolation, both PTY jobs, both backend jobs and three
publication shards passed. AMD64 exec publication was still running. Full-product
completion remained red. These newer job statuses are not a new downloaded
artifact proof. [Native run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282779),
[Docker/unit run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282776),
[PTY run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282777),
[publication run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282785).

## Problems found, and their disposition

1. First real PTY acceptance missed a resize. The supervisor now refreshes only
   its exact owned Docker client; the fixture paces queries instead of flooding
   them. Corrected native acceptance passes. The exact original installed-client
   cause was not proved; do not claim the combined fix identifies one sole cause.
2. The first detach test expected successful export, but the real client returned
   an error. ANV correctly refused a patch. The fixture and docs now distinguish
   the observed abort from unverified successful detach behavior.
3. Review found evidence-validator schema/phase holes and a hypothetical
   zero-detach ordering gap. The offline checker was corrected with 25 targeted
   controls. The unexercised production-harness zero-detach branch still needs
   stronger exec-start/export-pause/death ordering before any future claim.
4. The PTY harness used a different build recipe from native packaging. The
   distinction is recorded rather than pretending the bytes match. Use the
   candidate recipe for the next real workflow to remove this avoidable gap.
5. Early review found the proposed full-directory export cannot prove deletion:
   pinned Docker/Moby can silently omit a socket and still finish a valid TAR.
   That new mode is not implemented or enabled. It needs independent exact-CID
   path/type/ancestor observations with an error-distinguishing absence contract.
   A plain failed copy, diagnostic string or archive omission is insufficient.

Original failed runs remain in [115](../../harness/evidence/115-initial-native-summary.md).
Review findings/fixes are in [117](../../harness/evidence/117-backend-evidence-review.md)
and the [119 backend design review](../../harness/evidence/119-backend-reviewed-text-design.md).
Earlier owner-reported usage-policy notices have no available diagnostic; no
cause is invented. They are not the current implementation prerequisite.

## Where the execution process can be faster

The work has progressed through many small reviewed components. Repeated CI and
bespoke evidence cycles have delayed broader integration. That granularity and
maintenance burden deserve review; a passing internal component is not a usable
end-to-end product milestone.

At `27950d8`, relative to the merge base with `origin/main`, textual additions
include 521,899 lines across 982 evidence files, versus 18,892 lines across 123
`cmd/` and `internal/` application/test files. Binary evidence is not included in
these line totals. This is a repository-size observation, not a measurement of
time spent or proof that a particular security check is unnecessary.

Concrete improvements to apply:

- Implement a whole usable flow per phase after early design review, with a
  concrete acceptance matrix. Avoid declaring a model-only API a product success.
- Build and test the actual candidate recipe from the start, instead of creating
  a second recipe and qualifying its relationship later.
- Reuse verification machinery with explicit source/scoped manifests; preserve
  historical proofs without copying another large verifier for every minor step.
- Report routine progress in the PR, and batch repo summaries at milestones.
  Documentation-only status commits may use `[skip ci]` after confirming operative
  source is unchanged. This avoids cancelling/restarting long jobs. Product,
  security, harness and build changes still require their applicable full checks;
  no required release gate is waived.
- Keep remaining Podman proof work on its required dependency path, while finishing
  the immediately usable coding workflow. The full cross-platform contract remains
  mandatory; a Linux milestone cannot complete it.

## Next implementation and review targets

1. Finish native qualification of the implemented owner-digest-bound manual
   change-plan/export workflow, including the hosted fixture correction121.
   Existing V1/V2 commands keep their current strict behavior. Local-only results
   do not replace candidate command execution on all six actual native targets.
2. Specify/review/qualify the bounded read-only Docker path-status adapter, then
   integrate complete frozen export and CLI workflow. No new mode admission until
   candidate/ancestor types and proven absence are independent of TAR omission.
3. Run the complete candidate-byte stream/PTY create/edit/delete workflow on both
   native Linux architectures and all six native core targets; apply patches only
   to separate synthetic repositories and preserve original files.
4. Continue explicit dependencies/network/limited real-agent auth, common Podman
   Work/recovery, native/VM/WSL2 backends, portable trusted injection, final attack
   matrices, packages and full-product review. Runner/account choices remain
   deferred until needed; no real credentials are requested now.

Please review the authority/error contracts and prioritization, not just green
job counts. Suggest smaller safe implementation paths or redundant work to remove.
Do not treat a fixture repair, unrun test, source lookup, mock or cross-build as
actual platform/backend acceptance. There is no reliable full-product completion
date yet; major integration work and real platform/account acceptance remain.
