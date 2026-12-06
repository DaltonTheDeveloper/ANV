# Experimental Podman cleanup-only recovery

`work-recover` makes an existing narrow recovery path available to the owner CLI.
It requires the same explicit protected Podman profile and private runtime state
as the experimental [finite workflow](FINITE_PODMAN_WORKFLOW.md). Native rootful
Linux is required; Windows/macOS/WSL2/desktop VM paths remain unqualified.
At source4fdca57, actual AMD64/ARM64 canonical CLI recovery, live-lease and spent
refusal cases pass, plus four pending-policy retained-refusals. Original evidence
is retained in [158 observations](../harness/evidence/158-157-native-results.json).
Current-source regression refresh is pending; full active recovery remains unsupported.

This command applies when known-terminal work already durably handed off
cleanup, but no container-deletion request began. ANV checks the complete unspent
cleanup seal, exclusive ownership of the journal, same original service/boot/image,
paused container and fresh original native identity/parent. It then performs only
the existing exact cleanup. It never resumes work or recovers a patch, selected
files, captured guest output or guest status.

The finite-agent rejected-range path added in159 can also reach this same seal
before cleanup starts. A seal proves the required cleanup facts; it does not prove
that the agent returned an accepted result in0–124. Recovery continues to return
only a cleanup receipt. Fresh native acceptance of that new path remains pending.

Run outside agents, using the original profile/state and exact image/transaction:

```sh
anv --runtime-state /owner/runtime-state --podman-profile /owner/podman-profile \
  work-recover sha256:ORIGINAL_IMAGE_DIGEST ORIGINAL_TRANSACTION
```

The command never reads stdin or an unlock key. Missing selectors, unsupported
platforms, a live owner lease, incomplete/unknown/cancelled work, a spent seal or
any already-begun deletion are refused. A retained transaction diagnostic does
not itself make that transaction eligible. There is no automatic service restart,
engine fallback, state adoption, deletion retry or active-cancellation cleanup.

On checked completion ANV prints a cleanup-only receipt and exits0. A refusal
exits1 without a success receipt. Preserve the profile/state for inspection on
failure. Owner output is synchronous: a short/broken output write can occur after
cleanup already completed, can leave a displayed prefix and returns an error.
A spent transaction still refuses replay, including when the first receipt was
lost. The command does not promise rollback or safe retry after output loss.

The command uses a two-minute context. That does not forcibly preempt synchronous
filesystem operations or an arbitrary blocked trusted output writer. No general
hard-wall or atomic-output guarantee is added.

Full active cancellation/recovery, public/common backend qualification, native VM/
WSL2 paths, online agents and all cross-platform release gates remain required.
See [current status](control/CURRENT_STATUS.md) and
[157 implementation/evidence](../harness/evidence/157-owner-cleanup-recovery.md).
