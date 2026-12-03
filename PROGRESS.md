# ANV progress — start here

Updated 2026-12-03. Branch `feat/anv-v0.1-verification`, existing [draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
**Goal active; full cross-platform v0.1 release BLOCKED.** No merge or publication is authorized.

For another ChatGPT/Codex, read the [short review brief](docs/control/PROGRESS_AUDIT.md),
[handoff](HANDOFF.md), [release gate](RELEASE_GATE.json), and
[mandatory 80-gate contract](harness/COMPLETION_CONTRACT.json).

| Area | Implemented progress | Remaining requirement |
| --- | --- | --- |
| CLI and vault | Common literal dotenv, encrypted owner-private storage, inert references, retained originals, migration/rotation/backup/recovery and signed projections; scoped six-native tests recorded | Portable trusted-application injection, exhaustive faults, actual WSL2 and current full-product native acceptance |
| Coding workflow | Offline edit/test/subprocess/reviewed create/edit/delete patches; Docker and explicit experimental Podman finite/terminal paths on admitted native rootful Linux | Equivalent desktop VM/WSL2 paths, full cancellation and recovery |
| Dependencies and agents | Reviewed offline npm dependency example and saved owner work plans | Explicit online network enforcement, separate limited authentication, actual online Codex/Claude/generic agent tests |
| Release | MIT source, native candidate builds and component evidence | Final six-target packages/installers, reproducibility, attack matrix and final independent review |

Latest product increment is **phase 170**: the source-free Podman capability
command now shares the existing reviewed Work owner-session limit, retaining
earlier cancellation and all operation/security checks. The separate two-minute
limit was inconsistent with the full pipeline. Its first source-168 AMD64 positive
refused after a 120.20-second whole test, with state retained and zero project
cases. The exact failing stage/cause remains unknown; fresh acceptance is pending. Local full race/vet and both bounded independent reviews pass.
[Change, verification and original failure](harness/evidence/170-capability-session-budget.md).

At **19:57:56 UTC**, the source-168 CI job APIs exposed 69 jobs: 3 succeeded,
40 running and 26 queued. This is a non-final observation, not a full cohort or
artifact proof. Run metadata was sampled earlier than job metadata and can lag.
[Original API snapshot](harness/evidence/169-168-ci-observation.json).
The preceding source `49f2953` finished with 69 success / 2 failure across 71 jobs:
one ARM publication service-readiness prerequisite of unknown cause, plus the
mandatory incomplete-product gate. [Final snapshot](harness/evidence/168-167-final-jobs.json).

Phase 169 repaired stale progress entry points without changing product code. Older reports are retained in
[progress history](PROGRESS_HISTORY_168.md) and the
[audit history](docs/control/PROGRESS_AUDIT_HISTORY_168.md).

Next implementation priorities and review questions are in the
[review brief](docs/control/PROGRESS_AUDIT.md#remaining-work-in-priority-order).
No defensible full-product completion date is available. Runner/account choices
remain deferred by the owner; achievable implementation should continue.
