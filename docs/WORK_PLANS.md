# Save, check and run a reviewed coding-work command

`work-plan` saves the exact public arguments for an existing reviewed-change
command. `work-run` checks a separately retained SHA256 digest and invokes the
existing dispatcher with those arguments and the original input/output handles.
For offline plans, `work-plan-check` samples the same initial public-input checks before execution,
so changed or missing inputs can be corrected without starting a sandbox.
This avoids reconstructing snapshot, image, change-plan and backend settings for
a later invocation. Six native CLI targets and eight finite Docker saved-plan
sessions pass at the [recorded source](../harness/evidence/165-164-native-results.json).
Current-source refresh and broader PTY/Podman/VM/online qualification remain
separate; this admits no additional backend, platform, network mode or agent.

Prepare and review the snapshot, immutable image and change plan using the
[user guide](USER_GUIDE.md). Run owner commands outside any agent:

```sh
WORK_DIGEST=$(anv work-plan /owner/new-work.json \
  --runtime-state /owner/runtime \
  work-changes /owner/snapshot SNAPSHOT_DIGEST sha256:REVIEWED_IMAGE_ID \
  /owner/changes.json CHANGE_PLAN_DIGEST /owner/new-review.patch \
  /absolute/program --task 'edit selected public files and run their tests')

# Review the saved public JSON; keep its printed digest separately.
anv work-plan-check /owner/new-work.json "$WORK_DIGEST"
anv work-run /owner/new-work.json "$WORK_DIGEST"
```

Replace placeholders with reviewed values. Owner paths must be absolute on the
current host; Windows plans use ordinary drive paths, excluding UNC/device-prefix
forms. The guest program uses an absolute POSIX path such as `/usr/local/bin/node`,
including when a plan is prepared on Windows. Saving checks bounded syntax only;
it does not open the stored snapshot, signer, profile, runtime or image, initialize
resources, consume terminal input, or certify that those inputs exist or qualify.
The plan file itself uses the existing owner-controlled filesystem access rules.

The check command verifies the saved canonical bytes against the retained digest,
then runs the execution path's initial signer, snapshot, change-plan and unused
patch-path checks. It prints one fixed status line and no stored paths, arguments,
file contents or values. It neither invokes a guest program nor consumes owner
stdin. The saved runtime/profile selectors remain opaque: the check does not open
them, initialize runtime state, contact an engine or load a vault/unlock key.
Other owner input paths are still read in their selected role; this is not a
promise that arbitrary aliased paths cannot name another owner file.

This is a sample of initial public inputs, not an atomic reservation or backend
acceptance. The image, native platform capabilities, service/profile, runtime
state and terminal remain unchecked. Missing saved runtime/profile paths can
therefore pass this command. It stops before execution and the post-execution
authority reloads; every actual run repeats both initial and final checks. A
successful check writes no patch or saved approval, and a later change can refuse
the run. The new command's six-native compiled CLI acceptance is pending.

The four offline commands are `work-changes`, `work-changes-pty`,
`project-work-changes`, and `project-work-changes-pty`. Signed forms retain the
owner public-key argument in its original position. The only optional leading
selectors are `--runtime-state` and `--podman-profile`, each once; Podman requires
runtime state. A Podman plan can be prepared before moving to the supported
operator, but running it still requires the existing native rootful Linux profile.
There is no automatic backend or platform fallback.

The pinned remote online workflow also supports saved intent. Finite
`agent-work ... project-work-changes` commands retain their existing
`anv-online-reviewed-work-1` kind. The explicit interactive
`agent-work-pty ... project-work-changes-pty` pair uses a separate
`anv-online-interactive-reviewed-work-1` kind:

```sh
PTY_PLAN_SHA256=$(anv work-plan /owner/private/interactive-plan.json \
  --remote-worker /owner/private/remote.json REMOTE_PROFILE_SHA256 \
  agent-work-pty /owner/private/agent-pty.json AGENT_PTY_PROFILE_SHA256 \
  project-work-changes-pty /owner/private/project/owner.pub \
  /owner/private/snapshot SNAPSHOT_SHA256 IMAGE_SHA256 \
  /owner/private/changes.json CHANGE_PLAN_SHA256 /owner/new-terminal.patch)

# Review the public JSON and retain the printed digest outside the agent.
# Run from the actual native owner terminal, with its original input/output.
anv work-run /owner/private/interactive-plan.json "$PTY_PLAN_SHA256"
```

Use the separately created interactive agent profile and the same reviewed
inputs as the [online coding workflow](ONLINE_CODING.md). Saving opens no profile
or authentication file, reads no terminal input and contacts no worker. Each
interactive `work-run` enrolls the current native terminal again and repeats
the existing signed-input, profile, worker-capability and lazy authentication
checks. Terminal restoration, joined worker completion and final current-input
checks still precede manual patch export. Authentication remains in its separate
private file and transport frame. A saved plan contains neither its bytes nor a
terminal session. Finite plans and profiles cannot acquire the interactive
domain, and mixed finite/interactive command pairs refuse. `work-plan-check`
refuses both online kinds; it does not grant online capability or authentication.

The JSON contains only `version`, `kind` and exact `args`. It has no environment,
input stream, unlock key, network or authentication field. Do not put project
secrets or authentication values in task arguments. Keep the plan and its digest
outside the agent; a digest supplied by the agent or freshly recomputed from an
unreviewed replacement is not owner verification. Canonical bytes, external digest,
valid UTF-8, exact command layouts and existing argv bounds are required.

Every run performs the existing current signer/snapshot/change-plan/patch-path,
platform, profile, guard, terminal and cleanup checks. Saving does not cache their
authority, revoke them, replace a signed trusted-run approval, or grant recovery.
PTY input/output descriptor identities pass through unchanged. Task arguments
after `/program` remain literal program arguments, including flags; ANV does
not reinterpret them as owner options or expand shell/environment text.

The plan is reusable public intent, not a single-use token or an automatic retry.
An already-created patch still causes refusal. Use a newly reviewed plan and
output path for a new task; changing any saved argument requires a new digest.
Changing the file does not alter an invocation whose verified arguments were
already loaded. Active/unknown failures retain existing state and recovery
limits. A missing or mismatched digest never reaches the runtime.

Saved intent does not extend the supported backend, terminal or agent scope.
Actual guarded interactive-agent acceptance, recovery, common native/VM/WSL2
backend support and full-product gates remain separate mandatory work. See
[current status](control/CURRENT_STATUS.md).
