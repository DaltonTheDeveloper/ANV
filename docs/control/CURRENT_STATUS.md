# ANV current progress for review

Updated 2026-12-03. Existing `feat/anv-v0.1-verification`, draft PR #2.

## Current 168: check the selected Podman workspace before project intake

Added the experimental Podman route for `backend-check-changes IMAGE`: explicit
protected profile plus initialized private runtime state, with the existing
native owner-platform gate. The check submits only fixed generated public text,
one absent candidate and `/bin/sleep 0` through the existing finite Work path.
It validates exact returned text, empty output, exit0 and current context. The CLI
prints one fixed status; typed refusals and retention limits remain. Docker
behavior is unchanged. [Usage](../../docs/BACKEND_CHECKS.md).

Native acceptance is wired into the two existing legacy AMD64/ARM64 Work jobs,
before project/key/vault creation: fresh private state, uninitialized-state
negative, actual CLI initialization and success, complete service-bound journal,
exact resource sets and checked observer closure. Failed state is retained.
Actual new capability acceptance remains PENDING; no added backend/VM/WSL2,
PTY/cancellation recovery, auth, cleanup or retry grant follows.

Local full race/vet and 72 Python tests pass. Independent review found and fixed
status-write cancellation, missing native/execution receipt associations and a
nested float/int binding comparison. The new verifier and controls are registered
in ordinary CI and source freshness; an AST dependency check also closes the
older publication-matrix fingerprint omission. Both final reviews find no unresolved defect. Their original
finding/control evidence is recorded with [phase evidence](../../harness/evidence/168-source-free-podman-capability.md).

Parent source49f2953 CI is FINAL: 69 success / 2 failure across all71 jobs. Six
native/core and assembly, both Docker reviewed/PTY jobs, and all Podman Work/PTY
jobs pass. Two original Linux native report/checksum ZIPs verify the new bounded
pidfd groups and actual owned-child controls. No candidate/full-source/assembly
archives were reread or independently executed. The remaining component failure
is ARM publication-phase service readiness, before its intended fault matrix;
its cause is unknown. Original failure and exact source are retained. The other
failure is the mandatory incomplete full-product gate. Passing jobs do not prove
historical causes or a whole-cohort/full-backend repair.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Next: actual new capability results; common Docker/Podman native/VM/WSL2 admission
and recovery, full cancellation, explicit online policies and limited real agents,
portable trusted-app/migration faults, complete attack matrix, six final packages/
reproduction and final review. Runner/account choices remain deferred. Same
branch/draft PR #2; no merge/publication. No defensible full-product ETA.

For another ChatGPT/Codex: read the linked evidence, [handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json) and [mandatory contract](../../harness/COMPLETION_CONTRACT.json). Keep implementation, exact-source component results and full-product requirements distinct.
