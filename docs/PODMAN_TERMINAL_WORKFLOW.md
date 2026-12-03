# Experimental Podman terminal coding workflow

This explicit owner path requires native rootful Linux, a
[protected Podman service](design/PODMAN_SERVICE.md), private runtime state and a
reviewed immutable image containing the program and its dependencies. Current
scope and failures are in the [review brief](control/CURRENT_STATUS.md).
Windows/macOS desktop VMs, WSL2, online authentication and common public backend
qualification remain required product work. Use synthetic data.

Prepare a reviewed snapshot and change plan using the
[change-plan guide](../examples/changes/README.md). From a supported foreground
terminal, run outside any agent:

```sh
anv --runtime-state /owner/runtime-state --podman-profile /owner/podman-profile \
  work-changes-pty /owner/snapshot SNAPSHOT_DIGEST sha256:REVIEWED_IMAGE_ID \
  /owner/change-plan.json PLAN_DIGEST /owner/new-review.patch \
  /absolute/program --task 'edit selected files and run tests'
```

For a signed projection use `project-work-changes-pty /owner/owner.pub` in place
of `work-changes-pty`; the remaining arguments keep their order. Select only
reviewed public source. Signed projection enforces known migrated-original
exclusions; legacy selection remains the owner's responsibility. Unlock-key
options are refused. Host source/home, vault, key and socket mounts are absent.
Networking is offline; dependencies must already be installed in the image.

Stdin/stdout must meet the foreground, same-terminal and blocking-handle policy.
The guest receives terminal input, resize controls and streamed output. Edit,
test and exit normally to request a review patch. After joined I/O, checked
restoration, exact terminal/native verification, freezing and cleanup, verified
status0–124 can return reviewed changes. The owner reloads the signer, snapshot
and plan before creating the patch. Review/apply it separately. Guest0 maps to
ANV0; accepted nonzero PTY statuses map to their verified value. This differs
from the [finite workflow](FINITE_PODMAN_WORKFLOW.md), whose accepted nonzero
status maps to ANV1.

Implemented in161; twelve scoped signed/legacy native AMD64/ARM64 cleanup cases
pass at the source recorded in [162 evidence](../harness/evidence/162-161-native-results.json).
Configured125/130/255 inputs are not independent numeric guest-status receipts;
current-source and full-product acceptance remain separate. A genuinely terminal status
125–255 remains outside result admission, while the existing exact pause/seal/
cleanup proofs can complete. ANV exits1 with a cleanup-only refusal; it returns
no selected files, guest status or patch. Terminal output already streamed cannot
be recalled. Guest text is untrusted; text claiming completion or cleanup does
not grant owner authority. Inspect the actual owner outcome and separately
created patch rather than relying on guest-displayed text.

The new path requires all I/O/control actors to join, successful terminal
restoration, genuine API terminal ACK and post-ACK native checks before cleanup
handoff. Capsule/API-root/outer-terminal closures remain checked. A later output
write can still fail after cleanup. Preserve the selected profile/state on an
unresolved refusal. Reserved Ctrl-P/Ctrl-Q detach, hangup, active cancellation and
unknown execution keep the existing retained-refusal behavior. No new active
cleanup, retry, state adoption or service restart is granted. Only the existing
[unspent known-terminal seal recovery](PODMAN_RECOVERY.md) remains available.

Restoring termios does not undo arbitrary terminal-emulator display sequences.
Full active cancellation, native/VM/WSL2/common backend and real online-agent gates
remain mandatory. [161 implementation, checks and evidence](../harness/evidence/161-terminal-rejected-cleanup.md).
