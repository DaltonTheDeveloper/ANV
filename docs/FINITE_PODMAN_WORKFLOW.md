# Experimental finite Podman coding workflow

Implemented in153. All16 actual native owner normal cases pass at source0ee7357
(AMD64/ARM64, signed/legacy); original artifacts are retained in
[156 evidence](../harness/evidence/156-154-finite-results.json). New authority
acceptance and current-source refresh are pending. Use synthetic data.
This explicit owner path requires native rootful Linux, an already provisioned
[protected Podman service](design/PODMAN_SERVICE.md), a reviewed immutable image,
and a private runtime-state directory. The default backend remains Docker.
Windows/macOS/WSL2/desktop VM paths and online-agent authentication remain required,
unfinished product scope. This increment does not qualify public backend admission
or complete cancellation cleanup.

Prepare a selected snapshot and reviewed create/delete plan using the existing
[user guide](USER_GUIDE.md) and [change-plan example](../examples/changes/README.md).
The program and all dependencies must already exist in the reviewed image.
Run these commands on the owner side, outside any agent:

```sh
anv runtime-init /owner/new-runtime-state
anv --runtime-state /owner/new-runtime-state --podman-profile /owner/podman-profile \
  work-changes /owner/snapshot SNAPSHOT_DIGEST sha256:REVIEWED_IMAGE_ID \
  /owner/change-plan.json PLAN_DIGEST /owner/new-review.patch \
  /absolute/program --task 'edit the selected public files and run their tests'
```

Paths, digests, image ID and program above are placeholders for previously reviewed
inputs. ANV does not pull an image, install tools, discover endpoints, elevate
privileges or fall back to Docker. To use a signed projection, replace
`work-changes` with `project-work-changes /owner/owner.pub`; other arguments keep
their order. Unlock-key options are rejected on coding-work commands.

The guest receives fixed empty stdin; ANV never reads or forwards owner stdin in
this mode. Supply the task through the program's ordinary arguments. Nonempty
stdin and interactive prompts are unsupported here; use the separately scoped
owner PTY command for supported terminal interaction. Stage only reviewed public
source; the signed projection enforces known migrated-original exclusions, while
legacy selection remains the owner's responsibility. Host source/home, vaults,
keys and daemon sockets are not mounted. Project values are not agent authentication.
Networking remains offline and
tools/dependencies must be preinstalled.

ANV verifies finite guest completion, freezes/collects reviewed candidates, and
completes exact normal cleanup before returning captured output. It then reloads
the owner signer, snapshot and change plan before exclusively creating the review
patch. Review/apply that patch separately; no host source is edited automatically.
Guest status0 produces ANV status0. A verified nonzero guest status1–124 can still
produce a valid review patch; the footer records that guest status and ANV exits1.
This finite policy differs from the Podman PTY's verified process-exit mapping.
The [PTY rejected-result cleanup path](PODMAN_TERMINAL_WORKFLOW.md)
implemented in161 also keeps125–255 outside result admission; fresh native
acceptance of that interactive cleanup path remains pending.

Implemented in159, awaiting fresh native acceptance: when the finite agent has
genuinely reached an API-verified terminal status outside0–124, ANV still refuses
the result. It can now complete the existing exact pause/seal/cleanup path after
all native, ownership and journal checks pass. The owner receives exit1 and a
cleanup-only refusal diagnostic; no guest status, captured guest output, selected
files or review patch are returned. The accepted result range stays0–124. This
change applies to the integrated finite agent, not seed commands or the PTY path.
The new synthetic native fixtures request125/130/255, but their owner receipts do
not independently attest each numeric guest status; they test rejected-range
cleanup and no-result behavior. They do not deliver a real signal to the guest.

If terminal verification, current authority, freezing, sealing or exact cleanup
cannot be proved, ANV retains the existing refusal/retention behavior. An active,
cancelled or unknown execution gains no cleanup authority. A cleanup-completed
diagnostic is emitted only after checked closure; a later output write can still
fail after cleanup. Preserve the original profile/state on an unresolved refusal.

Captured stdout/stderr are untrusted guest bytes, bounded by the finite transport.
They are printed after cleanup and may appear before a later owner-authority
check refuses patch export. Finite stderr is not the protected owner-only receipt
channel used by PTY acceptance fixtures. Output publication is synchronous: a
blocked owner writer cannot be forcibly interrupted by this adapter, and a short
or broken write may leave a displayed prefix. Publication failure withholds the
result/patch before patch creation; displayed bytes cannot be rolled back. A failure while printing the
final footer can occur after the patch was already created; inspect that file.

Execution/cleanup/unknown failures and cancellation before verified guard completion
return no files, verified status or captured guest output. Cancellation during
owner-side output publication may leave a displayed prefix as described above.
For an unresolved original transaction, the backend refusal prints its nonsecret
identifier and asks you to retain the selected profile/runtime state. A guest or
resource may remain; this is not a recovery or deletion grant. No automatic
active-cancellation cleanup, retry or adoption is implemented for this path.
The explicit [cleanup-only recovery command](PODMAN_RECOVERY.md) can consume an
already complete, unspent known-terminal work cleanup seal. Such a seal records
cleanup facts, not acceptance of an agent result. Active/unknown/cancelled work
remains ineligible; the retention diagnostic is not itself a cleanup grant.

Fresh actual acceptance must cover signed/legacy owner CLI cases on AMD64/ARM64,
empty guest stdin while an unused owner pipe stays open, verified0/7 status,
create/edit/delete/noop, exact separate patch application, original retention,
native done journals and resource cleanup. The existing direct finite tests stay
required. Four finite SIGTERM retained-refusal cases pass at source0ee7357. They prove
refusal/retention, not active cleanup. Native finite unknown/authority cases and
current-source refresh remain unqualified.
See [current status](control/CURRENT_STATUS.md) and [153 evidence](../harness/evidence/153-finite-owner-workflow.md).
