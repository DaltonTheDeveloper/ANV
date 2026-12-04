# 144 separate fixture images and preserve complete CI evidence

Goal ACTIVE; full cross-platform release BLOCKED/all 80 aggregate gates pending.
Same branch and draft PR2; no merge, publication, external posts or force push.

## Captured normal PTY acceptance and current limits

The143 PR PTY run47030183118 passed all4 AMD64/ARM64 × legacy/signed shards,
with8 full/exit7 project cases. [Four original ZIPs/API digests and case index](144-native-pty-positive-results.json)
retain actual24×80/40×100, guest interrupt/TTY subprocess/created Go test/DONE,
protected owner receipts, exact patch/manual tree/original/resource flags,
terminal restoration and two agent-bound resize pairs in every case. Existing
pinned checks also pass in the independent [offline data review](144-native-data-review.md).
This is captured normal component acceptance, not new independent native
execution, binary equality, complete cancellation or public/full-product admission.

Actual PR checkout9e63e995cd81c8bdffa6bf54abeb57a798296bea is a GitHub test merge,
while its head is2725bdec95eabf7fcdf5c115b63da224e64febcc. Both full Git trees
are04697901343bcc6da7902c766b9f0d9bf6ef92fb. The early index initially named only
the head as source; it now explicitly records both actual checkout and head.
The raw ZIPs were never changed. New144 checkoutee0483a0ae0a59359a55df0d773848d25343bd9a
likewise has the exact tree ofa1f4b61953d7636ea9ca32598d248622d9d0e429.

All8 passing changed-control waits are11.292–13.060s before their second ACK
hint; actual guest40×100 follows. This measures why a ten-second window started
before dispatch was inadequate in these runs. It does not retrospectively
establish every historical failure cause or turn a hint into an original ACK.
Provider/action/whole-work deadlines remain unchanged.

Keep the duplicate143 push cohort separate:3/4 PTY and5/6 finite jobs pass;
ARM64 legacy in each fails the old lifecycle prelude with DELETE transport
timeout before Work. PR finite has4/6 passing shards (both AMD64 project and
both cleanup-only recovery) and2 failed ARM project preludes. No union creates
a full finite pass. [Failed push ZIPs/diagnostics](144-push-failures.json) and
[failed PR finite ZIPs](144-early-finite-failures.json) preserve all four failures.

New144 layered-image acceptance is still unqualified. Its first AMD64 signed
case observed both sizes, interrupt and TTY subprocess, then the product refused
agent outcome before terminal ACK/created Go test/DONE. Both resize ACKs survive,
termios was restored, no forced fixture kill occurred, and no patch/cleanup was
qualified. [Original ZIP and diagnostic index](144-layered-pty-failure.json)
retain the failure. The ARM64 signed case completed the created Go test, then failed product exact
cleanup with an unknown mutation result; its ZIP and journal prefix are also
retained in that index. Both legacy shards passed. These are two distinct failures,
not evidence of a common OOM/IO/image-layer cause. No unknown cleanup is retried.
New144 has2/4 passing PTY shards and is unqualified.

[Observed scheduling after the push](144-ci-scheduling-after.json) shows exactly
8 PR workflows and no feature-push duplicates. The older143 runs were not
cancelled, and144 finite started after its older PR family finished. Current144
results remain pending/failed, without any gate promotion.

## Actual new failure evidence

At source `2725bdec95eabf7fcdf5c115b63da224e64febcc`, the PR ARM64 legacy and
signed finite shards both failed `TestPodmanAuthenticatedLifecycle` before Work.
The new closed diagnostic says `HTTP exchange transport timeout` during the
fixture-administrative exact container DELETE. [Both original ZIPs and API
size/SHA256](144-early-finite-failures.json) are retained. The result remains
unknown: no retry, inferred ACK, later-absence substitution or cleanup grant.
It is not the same as an observed parent-context expiration. The exact transport
cause is still not established. See the completed source143 cohort results above.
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
finish; no restart/cancellation is requested. Observed queue behavior is recorded above.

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
