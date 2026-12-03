# ANV current progress for review

Updated 2026-12-03. Existing `feat/anv-v0.1-verification`, draft PR #2.

## Current 166: check a saved coding-work plan before execution

Added `work-plan-check OWNER_PLAN EXPECTED_DIGEST`. It checks the saved canonical
intent and samples the existing initial signer/snapshot/change-plan/unused-patch
preflight, then stops before the runtime adapter. It consumes no stdin and prints
one fixed status line. No runtime/profile setup, image/platform/terminal check,
path reservation, patch, cached authority or backend grant follows. Every actual
run repeats all initial and final checks. Guard and execution preflight sources
are unchanged. [Usage](../../docs/WORK_PLANS.md).

Local full race passes (cmd 1.830s; unchanged packages cached), vet exits 0 and all
67 Python tests pass (12.096s). Three new test groups cover four command forms,
opaque Docker/Podman selectors, changed authority after a successful check,
existing/missing output paths, digest/cancellation and output failures. Native
six-target drivers require those groups and compiled check/refusal/restored-input
cases; primary and supplementary readers require the new exact-true evidence
flag. Fresh compiled native acceptance remains pending. Both final independent reviews find no unresolved defect. The
reviews and [phase evidence](../../harness/evidence/166-work-plan-preflight.md) record limits.

Source `1da1ec1` has passing statuses for six native CLI/core jobs and assembly,
Docker reviewed workspaces and PTY, publication, backend discovery and dependency
jobs. Two original native Linux supplements and both dependency ZIPs pass API
hash, bounded payload and exact-source checks. All eight saved-plan dependency
cases replay, including the new six-marker source-free root prelude. This is
component archive inspection, not independent native execution. The other four
native payloads, full source chunks and full assembly ZIP were not reread here.
[Dependency proof](../../harness/evidence/166-165-dependency-results.json).

Podman results remain separate: preserved original failures include two ARM
service-readiness refusals, an ARM source-free forward exec publication gate and
an ARM local-publication fault fixture's allocation/native-start prerequisite.
Their causes remain unknown and intended work is unqualified. Exact fixture
cleanup observations do not grant product cleanup authority. Original reports and
limits are in the [failure index](../../harness/evidence/166-165-failure-results.json).
Final source165 CI at 18:19:28 UTC: 66 success / 5 failure across all 71 jobs.
Four Podman failures and the mandatory full-product gate remain failed. See the
current CI snapshot linked from RELEASE_GATE.json.

Goal ACTIVE; full cross-platform release BLOCKED, all 80 aggregate gates pending.
Next: source-backed Podman diagnosis and common native/VM/WSL2 admission/recovery;
full cancellation; explicit online policies and separately limited real
Codex/Claude/generic agents; portable trusted-app/migration faults; full native
attack matrix; six final packages/reproduction and final review. Runner/account
choices remain deferred. Same branch and draft PR #2; no merge/publication.

For another ChatGPT/Codex: read the linked evidence, [handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json) and [mandatory contract](../../harness/COMPLETION_CONTRACT.json). Keep implementation, exact-source component acceptance and full-product scope distinct.
