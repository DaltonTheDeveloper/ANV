# 178: restore runnable CI without merging

Pulled before editing and updated the mandatory completion contract first.
Same branch/draft PR #2. Release BLOCKED, goal active, all80 aggregate gates
pending. No merge, publication, tag or force push.

## Observed issue and action

GitHub reports no automatic pull-request runs for implementation288bd4b,
metadata9f77431 or empty triggerfafea85. The PR is open/draft at the expected
head; check-runs at fafea85 are empty. Both connector and direct authenticated
GitHub API agree. The cause of missing automatic runs is unknown. An empty
commit did not solve it; further empty commits are not the recovery plan.

Manual workflow dispatch succeeds for existing verify.yml, podman-work.yml and
native.yml. [Original API status snapshot](178-ci-status.json) pins the actual
source/run IDs/time; queued/running is not acceptance. One initial native dispatch
used the display name native-core.yml instead of the file native.yml, returned404,
and was corrected. There is no change of permission, runner or security policy.

The new remote-worker.yml path separately returns404 and is absent from the
registered workflow inventory. Its dedicated Docker jobs are moved verbatim into
the registered reviewed-workspace.yml, with only the job ID renamed to
remote-docker. Existing reviewed jobs remain. Both native Linux architectures,
30-minute limits, fail-fast=false, read-only contents permission, public candidate
build, ANV_REMOTE_ONLY=1, external evidence paths and always-upload remain.
The unused standalone file is removed. Runtime/guard/drivers/modules are unchanged.
The new routing still requires a fresh dispatched run; it is not an acceptance fix.

## Reproduction and interpretation

At the current branch head, use:

```sh
gh workflow run reviewed-workspace.yml --repo DaltonTheDeveloper/ANV --ref feat/anv-v0.1-verification
gh workflow run podman-work.yml --repo DaltonTheDeveloper/ANV --ref feat/anv-v0.1-verification
gh workflow run native.yml --repo DaltonTheDeveloper/ANV --ref feat/anv-v0.1-verification
gh workflow run verify.yml --repo DaltonTheDeveloper/ANV --ref feat/anv-v0.1-verification
```

Inspect each run's head_sha and job results. Do not repeatedly dispatch a running
source. The full-product-completion job must continue failing while mandatory
gates are pending; that expected failure is distinct from unit/backend failures.
Do not remove an existing /etc/anv or private retained worker state to force tests.
Driver prerequisites and exact scope remain in [177](177-remote-guard-acceptance.md).

[Independent bounded routing review](178-ci-review.md) finds no issues in the
move. [Exact unchanged-job/source comparisons](178-routing-checks.txt) pass. Original177 review remains historical; moving
a workflow does not independently requalify actual native/backend execution.

## Next work

Inspect actual Docker/Podman remote positive/negative receipts and fix demonstrated
failures before extending transport scaffolding. Then complete common desktop
VM/no-share/WSL2 admission/setup/recovery, PTY/cancellation, enforced network policy
and separate limited real online Codex/Claude/generic credentials, portable trusted
application injection/faults, full attack matrix and final six-target packages/
reproducibility/review. Owner-deferred runner/account choices remain deferred.
There is no evidence-based full-product ETA or Linux-subset completion claim.
Historical owner-reported usage-policy notices have no available diagnostic cause;
these observed CI issues do not establish one.
