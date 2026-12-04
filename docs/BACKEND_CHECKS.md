# Check a reviewed workspace before using project inputs

`backend-check-changes` exercises a new private workspace with fixed generated
public text, a fixed `/bin/sleep 0` command, one present candidate and one absent
candidate. It checks the returned text and normal cleanup. It accepts no project,
snapshot, vault, key, authentication, input stream or agent-program argument.

The currently implemented owner paths require native rootful Linux and an
already reviewed immutable image with the existing offline tools. The Docker
path keeps its existing behavior:

```sh
anv backend-check-changes sha256:REVIEWED_IMAGE_ID
```

The experimental Podman path selects an existing protected, running service
profile and a separately initialized private runtime directory:

```sh
anv runtime-init /owner/capability-state
anv --runtime-state /owner/capability-state \
  --podman-profile /owner/podman-profile \
  backend-check-changes sha256:REVIEWED_IMAGE_ID
```

Replace the image placeholder with the exact reviewed 64-hex image ID. Keep the
profile and runtime directory outside all project and agent inputs. Follow
[controlled service setup](design/PODMAN_SERVICE.md) first. The command does not
initialize a profile, start/restart a service, pull an image, select another
engine or change a privilege, network or isolation setting. Podman requires both
selectors; `--runtime-state` alone does not add a Docker check mode.

The Podman check uses the same thirty-minute owner-session ceiling as reviewed
Work, because it runs that complete pipeline. An earlier caller deadline or
cancellation still wins. Individual requests, cleanup, resource limits and
unknown-outcome retention keep their existing bounds; this is not a retry or
recovery grant. The native acceptance fixture and CI job deadlines are unchanged.

A successful Podman check prints one fixed status line. It verifies this new
finite transaction's result and normal cleanup; it does not certify an empty
service, reconcile previous work, reserve future capability or qualify PTY,
cancellation recovery, VM/WSL2, online authentication or the full product.
Captured guest output must be empty and is never printed by this check.

A refusal may leave resources and an unresolved journal. Preserve the selected
profile/runtime state and exact transaction diagnostic. Do not infer absence,
restart the service, delete state or repeat a failed operation as recovery.
Existing recovery limitations apply; this command grants no new cleanup action.
Even a success status can be lost or partially written if owner output fails.

The first source-168 AMD64 positive returned a refusal after the whole test ran
120.20 seconds, before any project cases; its state was retained. The generic
refusal does not identify the failing stage. That CLI had a separate two-minute
ceiling; the shared budget change requires fresh native proof and is not a claim
that every prior failure had that cause.

Local wrapper/receipt tests are implemented. Actual new Podman capability
acceptance is pending in the existing AMD64/ARM64 legacy Work jobs, before any
project/key/vault setup, with a separate state, uninitialized-state negative,
actual CLI success, complete journal and exact resource-set checks. Their
receipt requires fixed command/output hashes and source-bound original records.
Local mocks and receipt fixtures cannot qualify a real backend. Native macOS,
Windows, VM/WSL2 and real online gates remain mandatory and unsupported by this
increment. See [current status](control/CURRENT_STATUS.md).
