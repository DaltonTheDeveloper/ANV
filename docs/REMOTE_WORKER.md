# Experimental finite remote coding worker

`remote-work` connects the owner CLI to an explicitly trusted Linux root worker.
The owner verifies a signed public projection and change plan locally. The
worker first runs a generated public capability control, then executes the
requested program through the existing Docker or explicit Podman guard. Returned
candidate bytes go through the original local revalidation and manual patch
writer. No patch is applied automatically.

Original two-architecture finite native Linux Docker and Podman component
receipts now pass at their recorded sources; see [Docker evidence](../harness/evidence/180-dpkg-path-remote-result.md)
and [Podman evidence](../harness/evidence/183-podman-results-macos-blocker.md).
The [trusted Linux worker installer](WORKER_INSTALL.md) prepares a dedicated restricted service and public bindings. Actual native AMD64 and ARM64 installation through ordinary-owner profile/check now passes; see the [recorded scope](../harness/evidence/208-installed-worker-and-native-owner-setup.md). Local SSH/finite receipts remain component tests, not desktop VM evidence. Separately explicit interactive/online paths are documented in [online coding](ONLINE_CODING.md); actual offline SDK UI passes, while authenticated coding remains unqualified. VM provisioning/no-share, WSL2 and complete recovery remain required unfinished work. These components cannot complete their aggregate release gates. Use synthetic data while those requirements remain blocked.

The worker receives public projected files, candidate names, immutable image ID
and public program arguments. It receives no vault, unlock/signing key, original
dotenv, owner input stream, inherited project environment, host repository/home
mount or engine socket. Its container network policy remains offline. Keep
credentials out of program arguments. Transport authentication is a separate
owner operation; it is never agent or provider authentication.

## Owner and worker prerequisites

Use a trusted, independently administered native Linux AMD64/ARM64 worker with
the existing protected rootful Docker layout or controlled Podman profile. The
current guard's actual kernel/resource/freezer/process/volume checks still run
for capability and again for actual Work. A ready SSH server is insufficient.
There is no automatic elevation, image pull, backend switch, service restart,
host execution fallback or host-key enrollment.

Install the reviewed matching Linux ANV binary at `/usr/local/libexec/anv`.
Protect `/etc/anv` as a root-owned private directory, with exclusively created
private configuration `/etc/anv/remote-worker.json`. Use a separate root-owned
private state parent. Configuration is canonical UTF8 JSON without whitespace
or a trailing newline:

```json
{"kind":"anv-public-finite-worker-config-1","backend":"docker","image":"sha256:REVIEWED_64_HEX_IMAGE","state_parent":"/var/lib/anv-remote","podman_profile":""}
```

For Podman, set `backend` to `podman` and `podman_profile` to the already protected
controlled service profile. Follow [Podman setup](design/PODMAN_SERVICE.md).
This does not automatically provision or qualify a VM. Worker/SSH administration,
protected configuration, approved image and trusted guest OS are prerequisites.

Use a dedicated public-key-only SSH account whose worker process actually runs
as root. Restrict its dedicated key to the exact forced command below, with
port/agent/X11 forwarding and PTY disabled. Disable user-controlled SSH environment
and startup hooks. Keep that account/key outside every project and agent. The
SSH daemon and worker are trusted components; this is not hostile-server
attestation. The ANV client uses no SSH config, agent, password, proxy, forwarding,
TTY or environment requests. Its command is fixed:

```text
/usr/local/libexec/anv remote-worker /etc/anv/remote-worker.json
```

## Bind a dedicated owner transport profile

In a native owner-private directory, generate a fresh transport key:

```sh
anv remote-keygen /owner/remote/transport.key
```

Only its SSH public key is printed for explicit worker provisioning. ANV writes
a domain-tagged key file; raw vault/signer/unlock keys are refused by this parser.
Existing files are never overwritten. A failed output may leave the new key;
retain it for inspection rather than repeating the command at the same path.

The administrator can export a canonical public worker description from the
actual reviewed Linux worker binary:

```sh
/usr/local/libexec/anv remote-describe /etc/anv/remote-worker.json
```

This root-only command ignores stdin and emits JSON without a trailing newline.
It reads the protected configuration, existing private state parent and held
running executable/machine/boot identities, then resamples configuration/identity.
It creates no worker state and runs no engine, capability test or SSH connection.
It does not read SSH/vault/provider keys. Its output contains only a description
kind, machine/boot/architecture, worker/config hashes, backend and public image ID.

Transfer those exact bytes and a separately retained SHA256 through a trusted
administrator channel. Obtain the Ed25519 SSH host public key independently.
Never approve a description, digest or host key just because a server presents
it. A description is no VM/no-share or backend-capability attestation.

Save the description as a bounded regular file in the owner's native private
remote directory, with current-user ownership/private modes or a protected
Windows owner DACL. ANV can then construct the profile without manual JSON:

```sh
anv remote-profile /owner/remote/new-profile.json /owner/remote/transport.key \
  127.0.0.1:2222 root PINNED_ED25519_SSH_WIRE_BASE64 \
  /owner/remote/worker-description.json DESCRIPTION_DIGEST
```

Use native absolute paths on each OS. This owner operation ignores stdin, opens
no network connection and reads no project vault/key/original. It requires exact
canonical description bytes/digest and the separate domain-tagged private
transport key, then exclusively writes/reopens/revalidates a private profile.
Only the profile digest is printed. Keep it outside agent control. It grants no
capability or agent authentication. The description's image is indirectly bound
by the existing config hash; use that exact image as the later explicit IMAGE
argument. No separate image field is added to the profile.

Reboot, worker/config update or key rotation requires a newly reviewed description
and a new profile/digest. There is no automatic refresh, overwrite or enrollment.
On publication/output failure retain the newly created file for inspection;
do not infer a completed profile from partial stdout or retry over it.

For manual setup, create an owner-private canonical profile, retaining its SHA256 separately from
agents. Use your native absolute key path; Windows requires a plain local drive
path and actual owner-private DACL. Replace every placeholder:

```json
{"kind":"anv-remote-worker-profile-1","address":"127.0.0.1:2222","user":"root","host_key":"BASE64_OF_SSH_WIRE_ED25519_PUBLIC_HOST_KEY","key_path":"/owner/remote/transport.key","key_sha256":"64_HEX_TRANSPORT_FILE_SHA256","machine":"32_HEX_LINUX_MACHINE_ID","boot":"LINUX_BOOT_UUID","architecture":"amd64","worker_sha256":"64_HEX_REVIEWED_LINUX_ANV_SHA256","config_sha256":"64_HEX_WORKER_CONFIG_SHA256","backend":"docker"}
```

`address` is an explicit canonical IP and port; no hostname/DNS or ambient endpoint
is used. Obtain the public host key and machine/boot/binary/config identities
through a separately trusted administrator channel. `host_key` is base64 of
the SSH wire public key (the middle field of an Ed25519 OpenSSH public-key line),
without the algorithm word or comment. Never accept an observed key on first
connection as approval. Reboot/update/rebind requires a newly reviewed profile
and digest; identity changes refuse. Machine/self receipts assert the trusted
worker's identity, not its physical VM provenance or no-share configuration.

Canonical JSON can be written with Python's `json.dumps(value,separators=(',',':'))`
using the field order shown. Hash the exact resulting UTF8 bytes with SHA256;
do not append a newline. The worker profile, configuration, transport key and
retained digests belong outside all project/snapshot/agent roots.

## Check and run

```sh
anv remote-check /owner/remote/profile.json PROFILE_DIGEST sha256:IMAGE_DIGEST
anv remote-work /owner/remote/profile.json PROFILE_DIGEST \
  project-work-changes /owner/owner.pub /owner/snapshot SNAPSHOT_DIGEST \
  sha256:IMAGE_DIGEST /owner/changes.json CHANGE_PLAN_DIGEST /owner/new.patch \
  /absolute/program public-task-argument
```

See [reviewed changes](design/NATIVE_REVIEWED_WORKSPACE.md) for signed projection,
candidate selection, text limits and patch review. `work-plan`/`work-run` can
store this exact `remote-work` intent. `work-plan-check` checks only current local
public inputs; it does not connect to or approve the remote worker.

Only `project-work-changes` is accepted inside `remote-work`. Legacy selection,
PTY, outer key/runtime/backend overrides and owner stdin are refused. Normal
guarded guest statuses 0–124 may return a valid manual patch; a nonzero status
makes ANV exit 1. Terminal/unknown results, protocol/SSH errors, changed identity,
bad frames, missing EOF or missing worker exit status withhold the result.

Captured guest output is untrusted, bounded and separate from protocol metadata.
It may be displayed before final local snapshot/signer/plan checks; displayed
bytes cannot be recalled. Any SSH diagnostic output refuses. A successful check
certifies only that source-free transaction, not a future Work or full platform.

On failure, retain the profile and guest state. A public connection nonce names
`remote-NONCE` under the configured state parent. It does not prove the directory
was created, whether cleanup finished or whether resources remain. Normal
cleanup may precede a lost reply. No result is recovered and no retry, adoption,
prune or automatic cleanup authority is granted by a nonce or connection loss.

For root protocol component controls on a dedicated synthetic native Linux host:

```sh
ANV_REQUIRE_ROOT_PROTOCOL=1 go test -race ./internal/remotework \
  -run '^TestRemoteWorker(RootProtocolOrderingAndRefusals|PinsActualRunningImage|RootDescriptionAndRefusals)$' -count=1 -v
```

Run as an explicit root fixture administrator. These tests exercise protocol and
native identity/state plumbing; they do not substitute for real backend/VM/agent
acceptance. See [design](design/REMOTE_CODING_WORKER.md) and the
[mandatory full-product contract](../harness/COMPLETION_CONTRACT.json).
