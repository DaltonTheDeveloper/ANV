# Online coding workflow

ANV now implements a finite Codex coding path through the same reviewed-file and
manual-patch pipeline as offline work. A normal owner uses a pinned SSH connection
to an explicitly administered Linux Docker worker. Local direct execution also
exists for an explicit root operator with root-owned private inputs; silently
sudoing a normal user's profile is refused.

At source `4f3906a`, the latest real-mode run passes actual Linux policy/image,
pinned same-connection SSH capability and guarded interactive tool controls.
Actions supplies an empty `ANV_TEST_OPENAI_API_KEY` binding at credential staging,
so no provider/model request occurs. All six native component jobs and candidate
assembly pass, including both development Mac Homebrew workflows; this is not the
full native/backend/agent contract.

Actual source059818e empty-auth/network-none Codex UI now passes startup,
whole-stream production filtering, owner Ctrl-C exit, EOF/join, terminal
restoration and guard cleanup. Its source-backed fixed mode queries stay inside
the guest. This qualifies the offline UI component. The same run's separate
SSH pre-auth fixture refused a shell warning, so that historical run remains failed.
The protected SSH execution route now passes readiness and exact retirement at
source8824; the earlier warning's cause remains unproven.
No authenticated application result or full native/VM/WSL2 acceptance is claimed.
Full release remains BLOCKED; the complete contract still applies.

## Prepare the worker

The worker needs native Linux, rootful Docker, the existing guard prerequisites,
root-owned `nft` and `nsenter`, and the reviewed immutable agent image. Build the
public-only pinned context, then retain the resulting image ID:

```sh
python3 examples/online-agent/build_context.py amd64 /absolute/new-context --fetch
docker build --network=none --iidfile /absolute/new-image.id /absolute/new-context
```

Use `arm64` only with its matching native image/worker. Fetching public build
assets is an explicit preparation step; ANV does not pull an image during Work.
Do not put credentials in the build context or image.

Use the [trusted Linux worker installer](WORKER_INSTALL.md) to prepare a dedicated service from reviewed local inputs. Native Linux AMD64 installation through an ordinary-owner pinned source-free check passed at source8824fc55, and ARM64 passed at sourceef2668c9. These source-free results do not qualify model work, recovery or a VM. Manual setup remains in [remote-worker administration](REMOTE_WORKER.md), including dedicated
public-key-only forced-command SSH authentication and private configuration/state.
Online mode additionally requires `/etc/anv/online-policy.json`, a root-private
canonical policy file, and its exact SHA256 in the optional
`online_policy_sha256` field of `/etc/anv/remote-worker.json`. An absent field
keeps the old finite worker configuration compatible and refuses online mode.
The worker's existing immutable image pin must name this reviewed agent image.

The policy shape is:

```json
{"kind":"anv-direct-ip-egress-1","destinations":[{"host":"api.openai.com","addresses":["OWNER_REVIEWED_PUBLIC_IPV4"],"port":443}]}
```

Replace the placeholder through a trusted administrative process and retain the
exact digest. This authorizes direct **IP:TCP-port tuples**, with fixed hosts-file
mapping. It does not authenticate a provider domain on shared CDN addresses.
DNS, IPv6, private/host/metadata destinations and unlisted tuples are denied;
no HTTP proxy is involved. Changing IPs/policy requires explicit new worker and
owner bindings. There is no automatic DNS refresh or broader fallback.

Create a new owner transport profile from administrator-provided identities using
`remote-keygen`, `remote-describe` and `remote-profile` as documented in
[REMOTE_WORKER.md](REMOTE_WORKER.md). Never trust keys or digests on first contact.

## Import and select public code

Install the matching verified ANV binary with the [local installer](../packaging/README.md).
Keep all private paths below outside the project and every agent projection.
Use native absolute paths; Windows needs current-owner protected private DACLs.

```sh
anv vault-init /owner/private
anv keygen /owner/private/unlock.key
anv --key-file /owner/private/unlock.key migrate /project .env /owner/private/project /project/.anv
anv --key-file /owner/private/unlock.key project-stage /owner/private/project /project /owner/private/snapshot .anv app.py test_app.py
```

Migration retains the original dotenv file. The public `.anv` contains inert
references, and the explicit signed projection contains only reviewed public
files. Record the snapshot digest printed by the last command. The agent does
not get an unlock/signing key, vault, original dotenv, host directory/socket,
project environment or automatic reference resolver. Test code must use mocks or
synthetic values. Separately approved secret-bearing execution uses the
[trusted-application workflow](TRUSTED_APPLICATIONS.md), whose first actual
native run currently refuses; it is not yet qualified for application use.

Create a bound change plan with `project-change-plan`, explicitly listing allowed
new/deleted paths, as in [reviewed changes](design/NATIVE_REVIEWED_WORKSPACE.md).
Keep its digest outside agent control. Patch application is always manual.

## Select separate agent authentication and run

Provision a dedicated, spending-limited Codex test account credential as a native
owner-private file. It is separate from project credentials and SSH transport
authentication. ANV checks its explicit purpose, format, ownership and digest;
key syntax cannot prove account provenance or a provider spending limit.

Pipe your password manager's output to the native import command, using an
existing private parent directory outside the project:

```sh
anv agent-auth-import /owner/private/provider.key --stdin --separate-limited-account
```

This command accepts a dedicated local byte-stream stdin pipe, refuses interactive input and
existing destinations, and prints only the new file's SHA256 for `AUTH_SHA256`.
Use native absolute drive paths on Windows. It accepts one final LF or CRLF;
other whitespace and extra input refuse. Cancellation while reading creates
no destination; a later failure can retain a private partial destination for
owner inspection. It never retrieves a project vault value or verifies a provider
spending limit. An already protected owner file remains valid input to the
existing profile command. The pipe must have one consumer; on macOS, force-kill
cannot guarantee restoration of its shared native pipe flags.

```sh
anv agent-profile /owner/private/agent.json codex /owner/private/provider.key AUTH_SHA256 /owner/private/online-policy.json POLICY_SHA256 IMAGE_SHA256 'Fix the selected application and run its tests' --separate-limited-account
anv --remote-worker /owner/private/remote.json REMOTE_PROFILE_SHA256 agent-work /owner/private/agent.json AGENT_PROFILE_SHA256 project-work-changes /owner/private/project/owner.pub /owner/private/snapshot SNAPSHOT_SHA256 IMAGE_SHA256 /owner/private/changes.json CHANGE_PLAN_SHA256 /owner/new.patch
```

You can save that exact pinned remote invocation as a reusable owner intent:

```sh
anv work-plan /owner/private/coding-plan.json --remote-worker /owner/private/remote.json REMOTE_PROFILE_SHA256 agent-work /owner/private/agent.json AGENT_PROFILE_SHA256 project-work-changes /owner/private/project/owner.pub /owner/private/snapshot SNAPSHOT_SHA256 IMAGE_SHA256 /owner/private/changes.json CHANGE_PLAN_SHA256 /owner/new.patch
anv work-run /owner/private/coding-plan.json CODING_PLAN_SHA256
```

Use the digest printed by `work-plan` as `CODING_PLAN_SHA256` and retain it outside
agent control. The plan stores the literal public arguments and digests; saving
it does not read authentication/profile files or connect to the worker. Each
`work-run` repeats the current original invocation's profile, signed-file,
authentication, transport and sandbox checks. It is reusable intent, not cached
approval or recovery authority. The patch destination must still be new on each
successful invocation. The current `work-plan-check` command supports offline
plans only and refuses online plans without reading their execution inputs.

The owner lazily reads/transmits provider authentication only after that same
pinned connection completes the source-free online capability check. Public work
and the bounded auth frame have separate types. The worker admits the explicit
policy, uses a fresh private network and auth tmpfs outside `/work`, runs the
actual pinned agent and returns candidate changes only after verified cleanup.
The owner rechecks current transport/profile/auth/policy/source authority before
publishing the patch. Unsupported configuration or uncertain teardown withholds
the result and retains transaction evidence; it grants no automatic recovery.

The agent intentionally can read its **limited provider credential**. It cannot
read project credentials that were excluded entirely. Do not interpret literal
token-output refusal as universal secrecy against encoded agent output. Keep raw
streams and patches private when account confidentiality requires it.

The immutable Codex wrapper selects its documented external-container mode from
the start. ANV's verified outer container remains the security boundary: no
privileged/host fallback, capabilities, writable root, host mounts or sockets are
added. A wrapper run directly outside ANV does not attest an admitted sandbox.

## Interactive terminal path under verification

The explicit interactive profile and pinned remote command are implemented.
Actual Linux guarded tool interaction and empty-auth Codex TUI startup, production
filtering, controlled exit, owner restoration and guard cleanup pass. Authenticated
application edit/test and the full native/backend terminal matrix remain required,
separate from the test account binding. Use the finite workflow above
for its existing independently scoped behavior; a successful terminal component
test does not qualify a real coding session.

Use the same reviewed snapshot, change plan, limited credential and pinned worker:

```sh
anv agent-profile-pty /owner/private/agent-pty.json codex /owner/private/provider.key AUTH_SHA256 /owner/private/online-policy.json POLICY_SHA256 IMAGE_SHA256 'Fix the selected application and test it' --separate-limited-account
anv --remote-worker /owner/private/remote.json REMOTE_PROFILE_SHA256 agent-work-pty /owner/private/agent-pty.json AGENT_PTY_PROFILE_SHA256 project-work-changes-pty /owner/private/project/owner.pub /owner/private/snapshot SNAPSHOT_SHA256 IMAGE_SHA256 /owner/private/changes.json CHANGE_PLAN_SHA256 /owner/new-terminal.patch
```

You can save that exact interactive invocation and launch it later from your
native terminal:

```sh
anv work-plan /owner/private/terminal-plan.json --remote-worker /owner/private/remote.json REMOTE_PROFILE_SHA256 agent-work-pty /owner/private/agent-pty.json AGENT_PTY_PROFILE_SHA256 project-work-changes-pty /owner/private/project/owner.pub /owner/private/snapshot SNAPSHOT_SHA256 IMAGE_SHA256 /owner/private/changes.json CHANGE_PLAN_SHA256 /owner/new-terminal.patch
anv work-run /owner/private/terminal-plan.json TERMINAL_PLAN_SHA256
```

Review the public plan and retain its printed digest separately. Its distinct
interactive kind records the exact profile paths, digests and command pair;
saving reads no authentication or profile input and makes no connection. Every
`work-run` repeats native terminal enrollment and all existing execution/final
checks. The plan carries no credential bytes or reusable terminal authority.
`work-plan-check` refuses online plans. An existing patch still refuses a later
run; use a new reviewed intent and output path for a new task.

This requires an actual attached native console on Windows or a foreground
controlling terminal with a UTF-8-compatible emulator on Linux/macOS. Redirected
input/output and unsupported consoles refuse. Your keystrokes go to the agent;
authentication uses its separate private credential-file stdin before the
interactive process starts. Project credentials and owner stores are excluded.

The display accepts a bounded ANSI subset. The guest adapter consumes only the
pinned Codex startup queries and supplies fixed replies inside its private PTY;
no query reaches the owner terminal. Clipboard controls and unknown host modes
remain refused. This conservative virtual profile does not advertise Kitty or
focus events, and has bounded queues and16MiB input/output streams per session.
The recorded actual offline SDK startup/exit control passes with this adapter;
authenticated sessions and the wider compatibility matrix remain unqualified.
POSIX display starts in UTF-8 mode and
finishes in a documented neutral cursor/paste/synchronized-output baseline.
Native kernel terminal modes and owned handles are checked and restored;
unknown prior emulator state or encoding is not snapshotted or reconstructed.
Arbitrary legacy emulators are not qualified.

The same pinned connection checks worker identity and source-free finite
image/policy capability before reading authentication. That readiness result
alone does not certify the interactive UI. Candidate files require verified
worker completion, joined I/O, native terminal restoration and current signed
input/authentication/profile checks before manual patch export. Docker's
attached-client completion does not attest a guest exit status or passing tests;
review the patch and use the separate fresh offline test workflow.

Finite profiles and saved finite work plans cannot authorize this terminal.
Local direct online PTY, automatic online recovery,
other agent terminals and the complete backend/architecture/profile matrix remain
unsupported or unqualified implementation scope. Cancellation, detach or unknown
teardown withholds a patch and retains private evidence; it grants no automatic
cleanup or recovery authority.

## Acceptance and remaining prerequisites

`harness/online_agent_acceptance.py` installs ANV as an ordinary owner, imports a
synthetic dotenv, stages public code, asks actual Codex to edit/test a small app,
replays only its approved file patch, restores original signed tests, and requests
a fresh offline guarded retest. It never executes returned application code on
the host. Public receipts report developer outcomes; raw streams stay private.

The existing `reviewed-workspace` workflow has automatic native network/security
controls and an opt-in real-Codex job. Real execution is conditional on successful
isolation checks, a source-free capability run in the actual Codex image, and
explicit limited-account inputs. The capability uses fixed public data and its
public synthetic bootstrap token; it makes no provider/model request. The designated test secret
is `ANV_TEST_OPENAI_API_KEY`; an empty/missing secret reports BLOCKED without a
provider call. The last real-mode run47301297743 stopped with
`BLOCKED_LIMITED_TEST_ACCOUNT_MISSING` after image/SSH checks passed. This means
the job received an empty secret binding; a repository/organization secret must
be available to this repository, and an environment-scoped secret additionally
needs the correct job environment. No environment label has been supplied for
that binding. Never put the key in chat, repository files or command arguments. The current CI route deploys an actual loopback OpenSSH daemon
with a fresh locked service account and one exact forced root-worker command.
It validates a source-free owner connection and joined service/account/config
retirement before staging the key. No forwarding, PTY, user environment, global
SSH config or default-key change is enabled. At b4d9297 the actual connection reaches the forced-worker capability, then
owned service join fails, so this route remains unqualified. Closed join
diagnostics await native execution; it provides no VM/no-share qualification. The legacy
synthetic peer remains an explicitly selected protocol fixture.

The acceptance driver uses the same owner CLI and pinned Linux worker on Linux,
macOS and Windows. Native preparation is registered for all six existing native
jobs: install, native binary identity, synthetic environment import/retention,
and signed public staging. A preparation pass does not qualify a remote agent.
Use `--expected-owner OS/ARCH` with `--prepare-only` or the explicit remote real
mode to require the actual native target. Windows uses native private DACLs and
local drive paths; it has no implicit WSL or local backend fallback.

### Native macOS and Windows owner workflow

The existing driver can create the owner profile from explicit administrator
bindings, then run the complete finite coding and isolated retest workflow.
Use an existing native-private transport key whose PUBLIC key the administrator
has already enrolled in the dedicated Linux service. Transfer the exact worker
description file, its independently retained SHA256, SSH host wire public key,
address and restricted user through a trusted administrator channel. The driver
does not enroll keys, discover hosts, accept a server-observed key, elevate, install
a VM, provision a worker or repair permissions on supplied files.

Install native Python and Git; Windows also requires the reviewed native
PowerShell7 installation used by the owner installer. The candidate ANV executable
must match the actual native owner OS/architecture and an independently retained
checksum. Use real native absolute paths, a fresh output directory below an
owner-private parent, and native-private transport, description, public-policy
and separately limited provider-token input files. On Windows use fixed local
drive paths with protected current-user owner/DACLs, not UNC, WSL, MSYS or shares.
Do not place credentials in arguments or the public source tree. A reachable
pinned Linux Docker worker, its already-present immutable reviewed image and
matching explicit online policy, and a separately limited funded account remain
external prerequisites.

For a native Apple Silicon owner, from the exact clean source checkout:

```sh
python3 harness/online_agent_acceptance.py \
  --binary /Users/alice/Downloads/anv --binary-sha NATIVE_BINARY_SHA256 \
  --output /Users/alice/private/new-coding-run --expected-owner darwin/arm64 \
  --worker-transport-key /Users/alice/private/transport.key \
  --worker-description /Users/alice/private/worker-description.json \
  --worker-description-sha TRUSTED_DESCRIPTION_SHA256 \
  --worker-address worker.example:2222 --worker-user anvworker \
  --worker-host-key TRUSTED_SSH_WIRE_BASE64 \
  --image sha256:REVIEWED_LINUX_IMAGE_HEX \
  --policy /Users/alice/private/online-policy.json --policy-sha POLICY_SHA256 \
  --auth-file /Users/alice/private/limited-provider.key --auth-sha AUTH_SHA256 \
  --limited-account-attested --real-codex
```

The equivalent native Windows ARM64 invocation in PowerShell7 is:

```powershell
python .\harness\online_agent_acceptance.py `
  --binary 'C:\Users\Alice\Downloads\anv.exe' --binary-sha NATIVE_BINARY_SHA256 `
  --output 'C:\Users\Alice\private\new-coding-run' --expected-owner windows/arm64 `
  --worker-transport-key 'C:\Users\Alice\private\transport.key' `
  --worker-description 'C:\Users\Alice\private\worker-description.json' `
  --worker-description-sha TRUSTED_DESCRIPTION_SHA256 `
  --worker-address worker.example:2222 --worker-user anvworker `
  --worker-host-key TRUSTED_SSH_WIRE_BASE64 `
  --image sha256:REVIEWED_LINUX_IMAGE_HEX `
  --policy 'C:\Users\Alice\private\online-policy.json' --policy-sha POLICY_SHA256 `
  --auth-file 'C:\Users\Alice\private\limited-provider.key' --auth-sha AUTH_SHA256 `
  --limited-account-attested --real-codex
```

Use `darwin/amd64` or `windows/amd64` with the matching native candidate on those
owners. All six `--worker-*` setup inputs are required together; they cannot be
mixed with the existing `--remote-worker`/`--remote-sha` profile route or a local
`--runtime-state`. Partial or mixed setup is rejected before file/tool access.
The existing explicit-profile route and native Linux local route remain usable.

After native installation and synthetic environment import/staging, the setup
route creates a NEW private `worker-profile.json` through `remote-profile` and
requires an actual `remote-check`. Only then may it create the agent profile or
read limited-provider credentials. Actual `agent-work` still performs its own
same-connection online capability before auth. The same pinned profile is used
for saved online work intent and the new offline guarded retest; profile identity
is checked again afterward. Only the approved application-file patch is replayed,
with original trusted tests restored for retesting. Returned code runs only in
the Linux guard; it is never imported or executed on the owner host.

Raw streams and failed/unknown state remain private and retained. Preparation,
profile creation or a source-free check is not a model/native-platform/VM result.
`--prepare-only` still performs no worker connection or provider operation. Each
actual owner target and account/worker combination needs its own successful full
run before that workflow is qualified; no macOS or Windows model success is
claimed by these commands or local controls.

For the explicit interactive acceptance path on a native ordinary Linux owner,
use the same driver and remote bindings with `--real-codex-pty` instead of
`--real-codex`, and require `--expected-owner linux/amd64` or `linux/arm64`.
This mode rejects a local runtime, absent remote route, root/changed credentials,
or a non-Linux owner before tool/input access. The regular finite macOS/Windows
route above remains separate. The Linux interactive actuator owns a fresh
controlling terminal for the actual saved interactive CLI command. Its public
completion text can trigger at most two Ctrl-C input bytes; it cannot qualify
work. Success also requires exact CLI0, real terminal/protected-stderr EOF,
restoration and descriptor closure, current intent, a valid approved-file patch,
and the unchanged fresh offline guarded original-test run. It does not verify a
Docker guest exit status or grant unknown/cancel cleanup or recovery. The limited
account and fresh actual interactive/model/native acceptance remain prerequisites.

The Linux guest can test denial of POSIX paths in its own namespace. Windows
owner paths are canonical data, with an explicit `win32_open_performed=false`;
they are never translated into host shares. Common share-path absence is only a
supplementary observation. Signed public selection, absent project canaries and
the actual backend mount/PID controls establish the boundary.

Implementation still required: local VM provisioning/image bootstrap/no-share
validation and recovery, interactive online PTY/cancellation/recovery,
dependency-install workflows, other online agents/backends and full native gates.
External prerequisites are separate: the limited funded provider test account;
native macOS/Windows/ARM64/WSL2 runners connected to a pinned qualified worker;
and actual desktop-VM/no-share acceptance hardware/configuration. No host choice
or missing test account substitutes for implementation.
