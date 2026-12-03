# ANV current progress for review

Updated 2026-12-03 10:16 UTC. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active. Full v0.1 release blocked; no merge or publication authorized.

The experimental finite offline owner edit/test/patch workflow is implemented.
At source0ee7357 all four new finite SIGTERM retained-refusal jobs, both recovery
jobs, all six native CLI/core targets and candidate assembly report success.
The latest snapshot is35successful/21running/1failed required full-product gate
across57jobs. Eight finite normal shards are still running. These are job-status
observations; original new artifact inspection and complete qualification remain
pending. Cancellation retains unresolved state; automatic active cleanup remains
unfinished. See [finite usage](../FINITE_PODMAN_WORKFLOW.md).

Source153's four paired normal shards exceeded900seconds; phase154 separates
direct and CLI contexts without removing cases or increasing the deadline. Its
separate ARM64 PTY authority failure remains unexplained. Earlier failed traces
remain preserved, even when later jobs pass.

The critical remaining product work is active cancellation/recovery and common
public backend use; Windows/macOS VM and WSL2 equivalence; portable trusted-app
injection; dependency/network/limited authentication and real online agent use;
then final six-platform packaging, reproducibility and independent review.
No Linux subset can complete the full contract. Runner/account selection remains
deferred by the owner and does not prevent current implementation work.

To speed review, inspect concrete workflow gaps and failed native traces, reuse
passed checks where source permits, and avoid spending each increment on another
standalone model verifier. There is no defensible full-product date yet, and no
recorded cause for prior UI policy messages.

[155 checkpoint and review priorities](../../harness/evidence/155-progress.md)
contains the job snapshot, scope, blockers and next work. [Handoff](../../HANDOFF.md),
[completion contract](../../harness/COMPLETION_CONTRACT.json) and
[release gate](../../RELEASE_GATE.json) preserve all80 required aggregate gates.
