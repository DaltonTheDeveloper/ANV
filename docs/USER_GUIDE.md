# Experimental user guide

Use synthetic values during development. A runnable
[offline local dependency example](../examples/dependencies/README.md) installs a
reviewed text package inside the disposable workspace; the original eight native
cases pass at their recorded source.
Saved public [work plans](WORK_PLANS.md) keep reviewed arguments and their digest
for later invocation; every execution repeats existing checks. Native CLI and
finite acceptance is source-bound; current refresh remains separate. The full cross-platform/online product
release gate is BLOCKED; a historical Linux subset does not complete it. The
baseline independent review does not cover new workspace code; real workspace
acceptance is recorded separately. Go 1.26+ builds
`./cmd/anv`; `anv help` lists commands. No command prints secret values.

## Owner preparation

Keep original inputs. Create an owner-private directory outside all repositories,
agent workspaces and container mounts. Generate a random 32-byte encryption key
using a trusted OS random source; keep it owner-private and outside agent access.
It is a raw key, not a password. Back up keys separately from encrypted backup data. The owner commands in
[the lifecycle guide](design/LIFECYCLE.md) rotate/restore into fresh generations;
there is no recovery of a lost random unlock key. Never pass values or this key on command lines.

Import syntax is `anv import INPUT PRIVATE_DIRECTORY PUBLIC_ANV`, with exactly
32 raw key bytes on stdin through EOF. Existing output files/vaults are refused.
The input is never deleted. If public-file creation fails after encrypted save,
the vault remains; inspect it using list/doctor rather than repeating import.
See [vault format](design/VAULT.md) for limitations.

`anv list PRIVATE_DIRECTORY` and `anv doctor PRIVATE_DIRECTORY` take the same
key stream. They emit only sorted names or vault status. The public `.anv` is
inert; ANV does not resolve it inside agent containers.

## Agent work and owner review

For optional private Docker workspace crash records, initialize a distinct state
directory with `anv runtime-init NEW_PRIVATE_STATE`, then put
`--runtime-state PRIVATE_STATE` before `work` or `project-work`. The supervisor
reports its transaction ID. `anv backend-recover PRIVATE_STATE TRANSACTION`
cleans only the identified interrupted workspace and refuses active leases.
Hosted Docker recovery and six-native state/lease/CLI checks pass (evidence040–041).
Read the exact scope and unresolved fault windows in [recovery](design/RECOVERY.md) before use.

The separate [controlled Podman service commands](design/PODMAN_SERVICE.md)
provision a private rootful administrator service on native Linux amd64/arm64.
Actual setup/lifecycle/effective-control checks pass in045; this does not enable
Podman `work`, `project-work`, trusted execution or common recovery. Keep its full
administrator socket outside agents. Rootless, macOS/Windows VM and WSL2 service
paths remain unfinished.

With that controlled service running, a trusted native rootful Linux operator can
run `anv podman-service-check PRIVATE_PROFILE`. It authenticates the actual Unix
request peer and checks bounded service version/info declarations (049–050/055).
It takes no project/key/image/auth input, does not pull an image or run a coding
session, and leaves Podman workspace/recovery admission disabled. Internal native
Linux kernel measurements pass their synthetic controls in055; they add no public
process-probe command or Podman project session. Development artifacts verify in056.

On supported Linux Docker, `anv backend-check IMAGE_SHA256` checks the reviewed
image's offline memory-workspace/freeze/copy/cleanup path using generated public
text before using a project. It requires preinstalled `/bin/sleep` and `/bin/tar`
in that image. It takes no key, source directory or snapshot. A missing freezer
or other runtime requirement refuses; no live-copy/host fallback is enabled.

For migrated projects, use the [copy-only migration and signed projection
workflow](design/MIGRATION.md): `project-stage` authenticates the owner-private
policy and refuses known originals/copies; `project-work` requires its distinct
signed snapshot plus the owner's separately supplied public authority. No unlock
key enters work. The following `stage`/`work` path is the legacy explicit-selection
workflow and does not enforce migrated-original exclusions.

Select and inspect ordinary text files explicitly. `anv stage SOURCE SNAPSHOT
FILE...` returns a review digest. Keep that digest outside the agent workspace.
Use `anv work` below for the sandboxed edit/test loop. For manual export from a
separate selected-file copy, use `anv export SNAPSHOT
EDITED EXPECTED_DIGEST NEW_PATCH`. Review and apply patches manually. ANV never
applies them. Binary files, additions/deletions and hidden paths other than canonical root
.anv references are unsupported.
See [staging rules](design/STAGING.md).

Build and review an image outside the untrusted agent. `anv guard sha256:ID
/program ARGS...` runs code already baked into that image. No repository, home,
secrets, metadata or socket is mounted. There is no proxy or online-mode fallback.
See [guard rules](design/GUARD.md). The separate workspace provides streamed
source editing without a host source mount. Named online integrations remain unsupported.

## Trusted execution

The owner initializes a signing authority, reviews a canonical plan and signs
its retained digest. The trusted image must carry the reviewed manifest label.
The approved image executes with exact fixed args, selected key names and offline
network. Program output is suppressed and approval is consumed once. Run these
commands only outside agents, as described in [owner protocol](design/OWNER.md).
The image and Docker daemon are trusted; suppressed output does not eliminate
side channels. A failed run needs a new reviewed approval. Failed container
cleanup reports failure; inspect the trusted Docker daemon manually before retry.
SIGINT/SIGTERM/SIGHUP request bounded cleanup. Expiry requires a responsive
owner-side supervisor and daemon; an uncatchable kill, supervisor suspension,
crash or daemon loss can leave the trusted program and selected environment
behind. See the owner protocol's transaction-specific recovery procedure.

See scripts/demo.sh for a source-preserving synthetic example, and
harness/isolation.sh for the actual disposable container acceptance workflow.

## Coding/edit/test/patch workflow (new product increment)

Stage an explicit selection first and retain the returned digest. Use a reviewed
local tool image with /bin/sleep and /bin/tar. Then:

```sh
anv work SNAPSHOT REVIEW_DIGEST sha256:IMAGE_ID NEW_PATCH /absolute/coding-tool ARGS...
```

The program receives input/output streams and edits a private disposable /work.
It sees only selected input, image contents and empty scratch HOME/TMPDIR. All
tools/dependencies must be available offline. No repo/home/.git/secret/socket is
mounted, no owner credentials are retrieved, and host project env is not inherited.
Complete the program/EOF to capture edits. Normal test failure can still save a
validated patch while returning failure; cancellation aborts without a patch.
Review/apply outside the agent, restage, and repeat. Trusted-run never consumes
this live working copy: the owner must separately review/build an immutable
image and approve its exact plan before supplying selected values.

Read examples/workspace/README.md and scripts/demo-workspace.sh for a complete
synthetic shell/Go example. These stream commands do not allocate a PTY. Named
online Codex/Claude integration remains unsupported. Container freezing is
required; unsupported runtimes fail before source intake. Current acceptance
status/provenance is recorded in RELEASE_GATE.json and docs/control/FINAL_REPORT.md.

## Reviewed create/edit/delete from an edited copy

The manual change commands operate outside the agent on a separate, quiescent
owner-controlled copy. They do not run a coding agent or admit sandbox
create/delete exports. Six-native verification at332e401 is recorded in123;
the changed source requires fresh qualification. Existing `export` and work commands keep their strict
existing-file behavior.

For a signed migrated project:

```sh
anv project-change-plan OWNER_PUBLIC SNAPSHOT SNAPSHOT_DIGEST NEW_PLAN CREATE_CSV DELETE_CSV
anv project-export-changes OWNER_PUBLIC SNAPSHOT EDITED SNAPSHOT_DIGEST PLAN PLAN_DIGEST NEW_PATCH
```

Legacy explicit snapshots use `change-plan` and `export-changes` with the same
arguments except OWNER_PUBLIC. No unlock key or runtime-state prefix is accepted.
Use `-` for an empty create/delete list; otherwise provide comma-separated exact
paths. Review the public JSON plan and retain its printed SHA256 separately.
The plan binds the snapshot and permits optional creation/selected-file deletion.
Only declared existing/new paths and their parents belong in EDITED; omit the
snapshot manifest/signature and unrelated files. Keep .anv canonical and present.

Plan bounds:64KiB, at most128 candidate paths,32 components/4096 path bytes,
portable ASCII names without case/parent aliases or reserved metadata names.
Text remains UTF8/LF with a final LF when nonempty, at most1MiB per file/16MiB
total. Empty creates/deletes and an empty result after authorized deletion are
supported. The copy must be stable during reading: sequential native operations
are not an atomic live-filesystem snapshot. Cancellation is checked between
bounded operations and immediately before exclusive output creation; an ongoing
filesystem operation cannot be atomically cancelled or rolled back.

The plan explicitly uses `text-100644` Git headers. They do not verify or enforce
the original's executable bits; Git may only warn about a mode mismatch. New
paths are absent from the snapshot, not necessarily the unselected original tree.
Review the patch and check/apply it manually to the intended repository revision;
ANV never applies it. Unsafe types/links, IO/permission errors, undeclared paths,
unauthorized omission, changed plans/baselines and wrong signed authority refuse.
Only raw checked Lstat absence can permit omission, never a failed secure read.

Run the [synthetic complete example](../examples/changes/README.md). Docker
archive omission does not gain absence authority through these manual APIs.

## Experimental sandbox create/edit/delete

Four separate commands implement the reviewed text loop. Sourcee04b1c8 passes
42actual native Linux AMD64/ARM64 cases with matching packaged candidate bytes;
this is a bounded component milestone, and prior pre-tool refusals remain
unexplained. They require
an explicitly root-run native Linux AMD64/ARM64 operator and rootful Docker at
the fixed local socket, protected default data root, native procfs/cgroup-v2,
pidfds/openat2/statx and effective whole-container freezing. No automatic
elevation or permission repair occurs. Windows/macOS VM, WSL2, rootless,
nondefault Docker roots and Podman paths refuse and remain required product work.

First use only a reviewed local immutable image containing `/bin/sleep`,
`/bin/tar` and all tools/dependencies. As that native operator, run the synthetic
setup/cleanup check; it receives no project, vault or key:

```sh
anv backend-check-changes sha256:IMAGE_ID
```

Prepare the explicit snapshot and public change plan as above. Review the plan
and retain both digests outside the agent. Run either legacy or signed commands:

```sh
anv work-changes SNAPSHOT SNAPSHOT_DIGEST sha256:IMAGE_ID PLAN PLAN_DIGEST NEW_PATCH /absolute/coding-tool ARGS...
anv project-work-changes OWNER_PUBLIC SNAPSHOT SNAPSHOT_DIGEST sha256:IMAGE_ID PLAN PLAN_DIGEST NEW_PATCH /absolute/coding-tool ARGS...
```

Add `-pty` to either command for an explicit owner terminal. The same reviewed
plan authorizes nested/empty creations and selected-file deletions; unrelated
build caches are ignored. Only bounded text candidates are read from the original
supervisor-held memory volume after effective freeze. Raw checked native ENOENT
can establish absence; Docker archive omission cannot. The supervisor closes its
retained handles before cleanup and rechecks the signer, snapshot and plan after
cleanup before exclusively creating NEW_PATCH. Unsafe types, lost identity,
unapproved deletion, cancellation or cleanup failure withhold the entire patch.
No unlock key is accepted and no project credentials, host files or supervisor
handles are passed to the tool. Source selection still requires owner review.

Use a trusted host. Supported Docker mounts can receive privileged host mount
changes while the tool is live. The host must not introduce sensitive mounts or
content into that workspace. ANV refuses export after detected mount changes;
that refusal cannot undo content the tool already read. Unrestricted host agents
and hostile same-UID host processes remain outside this boundary.

`--runtime-state PRIVATE_RUNTIME_DIR` is optional for these commands, using the
existing separately initialized source-free cleanup journal. A restarted process
cannot resume original descriptor custody or export an interrupted patch. Follow
the existing exact-transaction recovery procedure; never adopt unknown resources.
If setup refuses, diagnose the fixed daemon/data-root/kernel prerequisites rather
than changing their protections or substituting a rootless/VM runtime.

Stream tool exit1–124 may still save a validated patch while returning failure.
PTY client/restore failure refuses; successful client completion still does not
verify guest exit status. Text100644 headers do not verify original executable
modes. Review/check/apply the patch manually outside the agent to the intended
revision, then restage. The owner host and daemon remain trusted, including the
documented same-UID host-process limitation. Online agents and installation/
network-policy workflows remain unsupported.

Actual synthetic acceptance is runnable on a fresh supported native runner with
Docker, Go1.27.4, Python3, Git and noninteractive operator sudo:

```sh
ANV_REVIEWED_EVIDENCE_DIR=/absolute/new-evidence-directory bash harness/reviewed_workspace.sh
```

The driver refuses a dirty checkout, builds canonical native bytes, explicitly
runs its own synthetic fixture as root, and uploads only a finite evidence set.
This is component acceptance, not completion of the full cross-platform gate.

## PTY workspace sessions (Linux Docker)

The new `work-pty` and `project-work-pty` commands provide an explicit disposable
terminal session. At source `8d9f6d7`, all eight actual Docker cases pass on native
Linux AMD64 and ARM64, including signed projection with runtime state. Evidence
117–118 records exact source and limitations; original failures remain in 115.
The full platform/backend/online product and candidate-byte PTY acceptance are
still pending.
The command syntax matches the stream versions:

```sh
anv project-work-pty OWNER_PUBLIC SNAPSHOT REVIEW_DIGEST sha256:IMAGE_ID NEW_PATCH /bin/sh
```

Use blocking stdin/stdout on the same foreground Linux terminal. Pipes, redirected
output, background/foreign terminals and unqualified host paths refuse. The
existing `--runtime-state PRIVATE_RUNTIME_STATE` prefix is supported. No unlock
key is accepted by either work mode; the public authority verifies the snapshot.

Edit selected files, run subprocesses and save before exiting normally. Detach
behavior varies by Docker version: the tested Docker 29.4.2 returns an error on
Ctrl-P/Ctrl-Q and ANV withholds the patch. Portable detach export is unqualified.
After client status 0, ANV restores host termios, freezes the workspace, validates selected output and cleans its
exact resources before exporting the manual-review patch. The guest program's
exit status remains unverified; a session-end message is not an agent-success
receipt. Nonzero PTY client status, cancellation, restore failure, unsafe output
or cleanup failure withhold the patch. The separate stream mode retains its
existing nonzero-agent review-patch behavior.

Only the original selected text paths export. New/deleted/binary files, online
agent auth/network/dependency installation, Podman and Windows/macOS/WSL2 backend
PTY admission remain unsupported. Termios restoration does not reset arbitrary
terminal-emulator display sequences. Read [PTY scope and tests](design/WORKSPACE_PTY.md).

The separately selected [experimental Podman owner terminal workflow](PODMAN_TERMINAL_WORKFLOW.md)
requires an explicit protected profile/private runtime state and native rootful
Linux. Its verified status policy and known-terminal cleanup differ from the
Docker path above; public cross-platform backend admission remains unqualified.

Atb28f95a, the internal fixed source-free Libpod resource lifecycle also passes
actual rootful Linux amd64+arm64 tests (review059, actual061, artifacts062).
Creation, ownership refusals, authenticated running/frozen transitions and exact
container/volume removal are verified within that scope. It adds no public
Podman coding session, project/auth input, exec/archive or recovery selector.
Common Work and V2 journal integration, native VM/WSL2 and online/full-product
gates remain mandatory. First626removal failures remain failed in060.
