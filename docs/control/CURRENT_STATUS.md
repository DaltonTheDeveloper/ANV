# ANV current status

Updated 2026-12-03, phase 170. Goal ACTIVE; full cross-platform release BLOCKED.
Same `feat/anv-v0.1-verification`, draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
No merge or publication is authorized.

Start with the compact [progress page](../../PROGRESS.md) and
[review brief](PROGRESS_AUDIT.md) for implemented features, known defects, exact
verification limits, remaining product work and ways to accelerate execution.
[Historical updates](PROGRESS_AUDIT_HISTORY_168.md) remain available.

Latest product increment: **170, common reviewed Work owner-session budget**.
The fixed-input Podman capability check now uses the existing thirty-minute
reviewed Work ceiling, preserving earlier caller deadlines and cancellation.
Per-operation/cleanup/resource/security and native fixture/job bounds remain.
The initial source-168 AMD64 positive refused after 120.20 seconds before project
cases; state was retained. The generic refusal does not prove its failing stage
or cause. Fresh native acceptance is pending. Local full race/vet and both bounded independent reviews pass. [Evidence](../../harness/evidence/170-capability-session-budget.md).

At 19:57:56 UTC, source-168 APIs exposed 69 jobs: 3 success, 40 running,
26 queued. This non-final observation is not a complete cohort or artifact proof;
older run metadata can lag job metadata. [Snapshot](../../harness/evidence/169-168-ci-observation.json).
Previous source `49f2953` finished 69 success / 2 failure across 71 jobs:
ARM publication service-readiness prerequisite of unknown cause and the mandatory
incomplete-product gate. [Original final snapshot](../../harness/evidence/168-167-final-jobs.json).

Phase 169 changed documentation only. All 80 aggregate gates remain pending.
Common Docker/Podman desktop VM/WSL2 execution/recovery, full cancellation,
online policies/separate limited real agents, portable trusted-app/fault coverage,
full matrix, final packages/reproducibility and final review remain required.
Runner/account choices stay deferred. No defensible full-product ETA is available.
