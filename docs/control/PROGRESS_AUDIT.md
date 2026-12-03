# ANV review brief

Updated 2026-12-03, phase 170. Same `feat/anv-v0.1-verification` and
[draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
**Full product BLOCKED; goal active; all 80 aggregate completion gates pending.**
These aggregate gates each require more than the passing component tests.

## Read this before judging progress

The latest product increment (170) shares the existing thirty-minute reviewed
Work owner-session ceiling with the source-free Podman capability command.
Earlier cancellation and per-operation/security/native-fixture/job limits remain.
Its initial source-168 AMD64 positive refused after a 120.20-second whole test,
with retained state and zero project cases. The separate two-minute CLI ceiling
was inconsistent with the full Work pipeline, but the generic failure does not
prove its exact stage/cause. Fresh native acceptance remains pending.
[Change and original failure](../../harness/evidence/170-capability-session-budget.md).

Phase 169 repaired documentation only. The previous top-level `PROGRESS.md` opened
with a phase-132 failure, while the newer handoff described phase 168. The old
audit also repeated many historical updates above its review advice. This made
current progress hard to assess. The new entry points are compact; all old text
is retained in [audit history](PROGRESS_AUDIT_HISTORY_168.md) and
[progress history](../../PROGRESS_HISTORY_168.md).

Read [HANDOFF](../../HANDOFF.md), [FINAL_REPORT](FINAL_REPORT.md),
[RELEASE_GATE](../../RELEASE_GATE.json), and the
[completion contract](../../harness/COMPLETION_CONTRACT.json) before editing.
Pull first, retain this branch/PR, and update the mandatory contract before
product changes. No merge, publishing, external post or force push is authorized.

## Implemented features and exact limits

| Feature | Evidence or usable entry point | Limit |
| --- | --- | --- |
| Dotenv/vault, original-preserving migration, rotation/backup/recovery, signed source projection | [Owner guide](../OWNER_QUICKSTART.md), [migration design](../design/MIGRATION.md), `internal/vault/` | Scoped six-native core/lifecycle evidence; portable trusted-app injection, exhaustive faults, WSL2 and final full-product native gates incomplete |
| Offline reviewed coding loop on native rootful Linux Docker | [User guide](../USER_GUIDE.md), [reviewed workspace](../design/NATIVE_REVIEWED_WORKSPACE.md), `internal/guard/` | No equivalent desktop VM/WSL2 or online-agent qualification |
| Explicit experimental native rootful Linux Podman finite and terminal workflows | [Finite guide](../FINITE_PODMAN_WORKFLOW.md), [terminal guide](../PODMAN_TERMINAL_WORKFLOW.md), [recovery limits](../PODMAN_RECOVERY.md) | Full active/unknown cancellation/recovery and common native/VM admission unfinished |
| Offline dependency installation and saved work plans | [Dependency example](../../examples/dependencies/README.md), [work plans](../WORK_PLANS.md) | Offline local package only; no online registry/auth claim |
| Latest selected-backend capability command | [Usage](../BACKEND_CHECKS.md), [phase-168 evidence](../../harness/evidence/168-source-free-podman-capability.md) | New Podman native acceptance pending; success cannot authorize old transaction recovery or new platforms |

The agent must never receive project values, original dotenv files, owner stores,
host source/home/vault/key mounts or engine sockets. Inert refs, encrypted
owner-private secrets and separate trusted execution remain mandatory. No proxy,
telemetry, ANV accounts or cloud dependency is introduced. Unsupported execution
must continue to refuse.

## Tests and failures — keep their scope separate

* Latest local phase-168 full race/vet passes; 72 Python tests pass. Bounded
  independent backend/security review found no unresolved defect after fixes.
  See [original reports and controls](../../harness/evidence/168-source-free-podman-capability.md).
* Source-168 CI job APIs at **19:57:56 UTC** exposed **69 jobs: 3 success,
  40 running, 26 queued**. This is non-final and includes only visible jobs.
  Earlier run metadata may lag those job observations. No current native
  capability or whole-cohort result follows. [Raw snapshot](../../harness/evidence/169-168-ci-observation.json).
* Previous source `49f2953` finished **69 success / 2 failure across 71 jobs**.
  Six native/core and assembly, Docker reviewed/PTY and all Podman Work/PTY job
  statuses pass. Two Linux native receipt/checksum archives were inspected;
  candidate binaries, full source and assembly archives were not reread.
* That source's ARM publication-phase job failed service readiness before its
  intended fault matrix. The cause is unknown; its original failure is retained
  in [phase 168](../../harness/evidence/168-source-free-podman-capability.md).
  The other failure is the mandatory incomplete full-product gate. Neither
  failing job should be waived or attributed to a guessed historical cause.

Review in 168 corrected status-write cancellation, receipt association/type
holes, source-fingerprint/CI registration omissions and a capture-test oracle.
Phase 167 corrected reproduced interrupted pidfd polling, with a bounded
same-owned-fd retry only for EINTR without event data. Its synthetic stress run
demonstrates a mechanism, not the cause of every prior daemon failure.

Earlier owner-reported usage-policy notices have no available diagnostic in the
recorded evidence. Their cause is unknown. There is no documented policy rejection
to explain the current CI queue or the remaining product work.

## Remaining work in priority order

1. Inspect fresh phase-170 capability acceptance and other failed prerequisites.
   Preserve original source-bound reports; fix demonstrated defects, retain
   unknown outcomes and reproduce the intended positive/negative case.
2. Deliver a complete common Docker/Podman owner workflow through native and
   desktop VM/WSL2 admission, setup and exact recovery. Start with an early
   boundary review and a concrete end-to-end slice; reuse existing native guard
   checks. No fallback may give agent code host/engine/owner-store access.
3. Complete active/unknown cancellation and recovery, explicit online network
   enforcement and separate limited agent authentication; run real Codex,
   Claude and generic agents with synthetic project secrets and positive/negative
   leak controls. A local package install or mock agent cannot satisfy this.
4. Finish portable trusted-application injection and native migration/filesystem
   faults, full required platform/backend/agent attack matrix, six final native
   binaries/installers/packages, reproducibility and final independent review.

The owner deferred runner/account selection: “we will decide that when we’re
there.” Do not request credentials now or treat that decision as permission to
reduce scope. Actual desktop VM/WSL2/native architecture runners and dedicated
limited provider accounts remain external acceptance prerequisites; corresponding
implementation and runnable verification must precede a request to use them.
Current commands and prerequisites are in [COMPLETION](../COMPLETION.md),
[COMPATIBILITY](../COMPATIBILITY.md), and the linked workflow guides. Unimplemented
platform/online drivers cannot yet provide final runnable acceptance; that is
remaining engineering work, not an owner setup task.

## What to speed up and what to review

Repeated tiny component/evidence phases have delayed broader usable integration.
Documentation drift also made progress appear stalled. Security checks remain
necessary; the execution process and duplicate proof work deserve scrutiny.

* Implement a usable end-to-end slice per phase, with early review and an actual
  positive/negative acceptance target. Avoid another standalone model/helper
  being presented as product completion.
* Reuse source-scoped verification and the candidate build recipe. Do not
  repeatedly download/reprove unchanged historical binaries or copy new bespoke
  evidence readers for routine changes.
* Keep durable updates short and link original reports. Documentation-only
  updates can skip duplicate CI after verifying operative source is unchanged;
  code/security/build/harness changes still require their applicable checks.
* Diagnose failures from exact source and retained originals. Separate fixture
  administration, job statuses, receipt inspection and actual native execution.
* Review whether the VM/transport and online policy designs can reach the full
  required matrix with less new authority and fewer moving parts. Reject any
  shortcut that exposes project secrets or host sockets to agent-controlled code.

There is no defensible full-product ETA yet. Remaining integration is substantial;
finishing one Linux feature does not complete v0.1. This brief is a review aid,
not a certification or a change to the completion contract.
