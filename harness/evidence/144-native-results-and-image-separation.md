# 144 separate fixture images and preserve complete CI evidence

Goal ACTIVE; full cross-platform release BLOCKED/all 80 aggregate gates pending.
Same branch and draft PR2; no merge, publication, external posts or force push.

## Actual new failure evidence

At source `2725bdec95eabf7fcdf5c115b63da224e64febcc`, the PR ARM64 legacy and
signed finite shards both failed `TestPodmanAuthenticatedLifecycle` before Work.
The new closed diagnostic says `HTTP exchange transport timeout` during the
fixture-administrative exact container DELETE. [Both original ZIPs and API
size/SHA256](144-early-finite-failures.json) are retained. The result remains
unknown: no retry, inferred ACK, later-absence substitution or cleanup grant.
It is not the same as an observed parent-context expiration. The exact transport
cause is still not established. Other source143 results are still being collected.
Earlier source2c633c0's six passing finite shards remain historical, separate
from these failures; successes across different runs do not form a new full pass.

## Separate the original prelude from the full Work image

Previously --work-flow added the complete Go SDK, Work probe and base64 runtime
to the one image used by every old source-free lifecycle/forward/kernel control.
Those old controls therefore created/deleted the large Work filesystem even
though they did not execute Go or Work. This is a fixture composition issue;
current evidence does not prove that it caused the DELETE timeouts.

The prelude now uses its original minimal Dockerfile/runtime: backend probe,
tar/sh/sleep and synthetic control. A distinct Work image is built FROM the
exact local full base image digest with pull=never, network=none and no cache,
adding all of the same Go SDK, Work probe, base64 and its dependencies. Both
immutable IDs/inspect records are reported separately. The shared build context
still contains Go/Work files; explicit COPY separates the image filesystems.

Actual finite/PTY Work receives the distinct full image ID, and the protected Go
observation must match it. Full SDK execution, reviewed patch/manual application,
original retention, exact resources, real product-owned large-image teardown
and all old limits remain mandatory. This does not replace Work with a smaller
image, skip prelude tests, grant cleanup authority, change production code or
qualify any backend. No host mount/key/auth/network policy or product dependency
is added. Native acceptance of the two-image fixture is still pending.

## Remove duplicate CI without removing required checks

[Explicit push and pull_request queries](144-ci-events-before.json) show that
2725bde launched all eight workflow families twice. The two families have up to
66 jobs competing for runners; a single complete family has 33 jobs, including
the intentionally failing full-product gate. These are separate runs, not a
combined successful proof.

All eight workflow headers now run on PRs, main pushes and manual dispatch.
Feature-branch changes require an open PR or manual dispatch for CI; this branch
already has PR2. Every job, matrix, step, permission, check name and timeout is
unchanged. Main is the observed remote default branch. Feature pushes therefore
use their PR's complete family instead of duplicating it with a second family.

cancel-in-progress=false keeps the active source's evidence intact while the
next phase waits in that workflow's event/ref group. GitHub permits one pending
run and can replace an older pending run with a newer one; this is not a durable
FIFO or a promise to retain every future queued phase. Avoid repeated operative
pushes before the pending phase runs. Existing143 PR/push runs are allowed to
finish; no restart/cancellation is requested. Actual queue behavior will be
checked after the push.

## Validation and independent review

Local Python controls: 32 pass in4.117s. Python compilation and diffcheck pass.
YAML BaseLoader comparison verifies all eight job/matrix/step/permission
structures and concurrency groups are unchanged. All production Go bytes match
2725bde; no redundant Go test rerun is claimed for this fixture-only increment.
The mandatory cross-platform completion contract was updated before edits;
no gate was promoted. Native fixture and new-source CI results remain pending.

[Backend image review](144-backend-review.md), [security image review](144-security-review.md),
[backend scheduling addendum](144-backend-scheduling-addendum.md) and
[security scheduling addendum](144-security-scheduling-addendum.md) pin exact
reviewed files. These are independent automated static reviews, without native
execution, provider operations, job changes or certification by the reviewers.

## Reproduce and continue

Use the disposable native prerequisites and exact jobs in podman-pty.yml and
podman-work.yml; never substitute a personal provider profile. Run both actual
AMD64/ARM64, legacy/signed PTY exit0+exit7 cases and all six finite/recovery shards.

```sh
python3 harness/podman_discovery.py amd64 podman-pty-out --managed-service --work-flow --work-shard pty-legacy
python3 harness/podman_discovery.py amd64 podman-work-out --managed-service --work-flow --work-shard legacy
```

Inspect both image records, the full Work image binding, actual guest geometry,
protected receipts and product cleanup. Failure journal hints only pace queries;
they never prove publication/ACK, Work resume or cleanup. Keep every unresolved
profile and all original failed evidence. Full normal PTY, qualified active
cancellation and public Podman remain unqualified until their actual gates pass.

The actual retained143 forward profile identifies fresh tool validation as the
main CPU cost, but no cache or identity-check shortcut is added here. Native/VM/
WSL2 equivalence, portable trusted injection, explicit dependency/network policies,
limited real Codex/Claude/generic agents, final six packages/repro/docs and final
review remain mandatory. No full-product completion date is supported. Runner/
account choices remain deferred by the owner; no new credential request is needed.
