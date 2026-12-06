# 155 progress checkpoint for external review

Recorded 2026-12-03 10:16 UTC. Goal ACTIVE. Full v0.1 release BLOCKED; all80
aggregate gates remain pending. Same `feat/anv-v0.1-verification` branch and
draft PR #2. No merge or publication. Pulled before edits; the mandatory
cross-platform completion contract was updated first.

## What exists

The owner CLI can run a finite, offline, sandboxed edit/test/create/delete
workflow and export a review patch through an explicit experimental Podman
profile and private state. It also has an experimental interactive PTY path.
The finite adapter uses empty guest stdin, publishes bounded untrusted output
after verified normal cleanup, and rechecks owner authority before patch export.
See [usage and exact limits](../../docs/FINITE_PODMAN_WORKFLOW.md).

The current supported experimental backend boundary is native rootful Linux.
Native CLI/vault/core and manual review components have actual Windows/macOS/
Linux AMD64/ARM64 coverage; that does not qualify their sandbox VM workflows.
Default Docker behavior and the project-secret boundary remain unchanged.

## Latest CI: source 0ee7357

[API snapshot](155-ci-progress-snapshot.json): 57 jobs, 35 successful, 21 still
running, one failed full-product gate. These are job-status observations, not
an independent artifact replay or a completed cohort.

- All four new finite SIGTERM retained-refusal jobs report success: both native
  Linux architectures and both signing modes. Both cleanup-only recovery jobs
  also report success. Original archive inspection is pending.
- All six native CLI/core targets and candidate assembly report success.
- Both Docker reviewed-workspace jobs, both Docker PTY jobs, all four scoped
  publication tests and the ordinary verify jobs report success.
- Eight split finite normal shards remain running. PTY and one baseline job
  are also unfinished. Do not treat running jobs as passing.
- The full-product gate fails because required aggregate evidence is missing.
  It remains mandatory and must continue to fail until all requirements pass.

Cancellation here means refusal with exact pending-state retention and no
patch/output/result. It does not provide automatic cleanup of an active guest.
Normal/public/full-cancellation qualification remains false.

## What slowed progress and what remains

Source153 put eight transactions in each900second normal shard. All four
shards exceeded that aggregate budget after ten complete direct/CLI pairs.
Phase154 separates direct and CLI cases, preserving every case and deadline.
A separate ARM64 PTY authority case refused before READY; its precise cause
remains unknown. [Original failures](154-153-native-results.json) are retained.
There is no recorded evidence explaining the user's earlier UI policy messages.

The larger schedule problem is unfinished product scope. Repeated Linux
component checks do not complete a cross-platform coding product. Reviewers
should prioritize these gaps and avoid treating another passing local model
test as equivalent to a usable workflow:

1. Finish finite owner authority/unknown-outcome checks, active cancellation and
   recovery, then qualify common public Podman use. Inspect failed native traces
   before changing guards; reuse passed evidence when source allows it.
2. Implement native Windows/macOS VM and actual WSL2 backend equivalence.
3. Complete portable trusted application injection, dependency installation,
   explicit network policy and separately limited agent authentication.
4. Run real Codex/Claude/generic positive-negative acceptance, then finish six
   installers/packages, reproducibility, documentation and final review.

Runner and limited-account selection remains deferred by the owner. Current
implementation can continue without that decision. Full completion requires
actual native and authenticated online gates; no Linux subset can satisfy it.
There is no defensible full-product completion date yet.

This checkpoint changes reporting only. The next implementation should close a
workflow gap; it must preserve inert refs, encrypted owner-only secrets, original
dotenv files outside agents, no host secret/source/socket mounts, and fail-closed
unsupported paths. No telemetry, proxy, service account or cloud dependency is
being introduced by this checkpoint.
