# Install an explicit Linux worker

`packaging/install-worker.py` prepares a dedicated Docker worker for the native
macOS, Windows or Linux owner CLI. Run it only as the administrator of a trusted
Linux AMD64/ARM64 machine. It does not create a VM or attest that host shares,
WSL2, other backends or a particular hypervisor are safe.

The first supported setup requires systemd, rootful Docker at its fixed local
Unix socket, an already present reviewed immutable image, Python3, OpenSSH
server, sudo and the usual system account tools. `/run/sshd` must already be a
real protected root directory. Install these prerequisites through your trusted
OS administration process. The installer does not install packages, pull an
image, find credentials, invoke sudo itself, or change the global SSH daemon.
Use the same trusted reviewed Linux ANV binary/checksum as the intended worker.

In a native owner-private directory on the Mac or Windows owner, run:

```text
anv remote-keygen NATIVE_ABSOLUTE_TRANSPORT_KEY
```

Transfer ONLY its printed `ssh-ed25519 BASE64` public line to the Linux
administrator. Save it as a single UTF8/ASCII line, optionally ending in one LF.
Do not add an authorized-key option, comment, CRLF or another key. Never transfer
the owner private transport key, a project vault/signing/unlock key, provider
authentication or source originals to the installer.

Run the trusted installer in isolated Python mode. All input paths are absolute:

```sh
/usr/bin/python3 -I packaging/install-worker.py \
  --binary /admin/reviewed/anv --binary-sha REVIEWED_BINARY_SHA256 \
  --image sha256:ALREADY_LOCAL_REVIEWED_IMAGE_SHA256 \
  --transport-public-key /admin/owner-transport.pub \
  --listen-address 192.0.2.10 --port 2222
```

Replace the documentation address with an actual explicitly administered local
IPv4 interface. There is no hostname lookup, wildcard bind or port fallback.
Configure external routing/firewall access yourself. Without `--activate`, the
installer validates and prepares files but does not start or enable a listener.
Add `--activate` only when you intend to start and enable this exact standalone
`anv-worker.service` now. Service activity is not authenticated worker capability.

For the separately explicit direct-online mode, also supply the approved PUBLIC
policy and its independently retained digest:

```text
--online-policy /admin/online-policy.json --online-policy-sha POLICY_SHA256
```

The installer requires canonical `anv-direct-ip-egress-1` JSON and copies the
bounded public policy to the protected worker configuration directory. The
native worker revalidates its exact policy and source-free capability before
any later separate provider-auth frame. The policy permits exact public
IPv4/TCP tuples, not exclusive authorization of a TLS domain on shared CDN
addresses. No DNS, IPv6 or project credential exception is added by installation.
Omitting both policy arguments prepares an offline worker only.

The installer exclusively reserves `/var/lib/anv-worker`, then creates:

- A root-private worker binary and persistent state under `/var/lib/anv-worker`.
- Private `/etc/anv/remote-worker.json` and optional `online-policy.json`.
- Standalone `/etc/anv-worker-ssh` configuration, new root-private host key,
  fixed forced entry and one restricted transport public key.
- A fresh locked `anvworker` account with no Docker or supplementary groups,
  no writable authority files, and one exact root sudo command.
- `/etc/sudoers.d/anv-worker` and `anv-worker.service`.

SSH password, keyboard authentication, user environment/RC, forwarding and SSH
PTY requests are disabled. Interactive ANV uses its separately guarded worker
PTY protocol; it does not enable SSH PTY allocation. The trusted host service
keeps the host namespaces required by the existing guard. Its systemd lifecycle
signals the managed control group and has a bounded stop grace; stopping or
force-killing it is never evidence of container cleanup or a recovery grant.

On success, save the JSON result. It contains the new host public-key wire value
and the path/digest of the actual worker's canonical public description. Transfer
those exact description bytes and a separately retained checksum/host key
through a trusted administrator channel. Protect the description as an
owner-private file on the owner OS, then use existing `anv remote-profile` and
`remote-check`; see [the remote worker guide](REMOTE_WORKER.md). No observed
server key is approved automatically. Machine reboot, binary/config/policy
change or key rotation requires a newly reviewed description/profile.

The service account is nonroot; only the exact forced command runs the trusted
worker as root. A private installation checkpoint records observations, not
capability, cleanup or release authority. No real agent has run just because
installation, service activity or an owner source-free check succeeded.

Preflight failures report only a fixed prerequisite category, never command output
or input paths. An empty unit-file inventory may exit1 under systemd; only
complete empty stdout and stderr are accepted for that fixed query. All other
commands retain their normal strict success rules.

Existing files, accounts, units, stale unit/prefix/global overrides or occupied
endpoints are refused before setup. Activation also requires the manager's
resolved DropInPaths to be empty before starting the exact unit.
A later failure retains its new namespace, account, keys, configuration and
possible active service for administrator inspection. There is no automatic
rollback, overwrite, recursive deletion, retry, uninstall or adoption of partial
state. Do not rerun at the same paths or remove persistent transaction state as
a shortcut. Unknown/active guest cleanup remains governed by the existing guard
contract. Native installer acceptance, provider accounts, actual model work,
VM/no-share qualification and the complete platform matrix are separate gates.

## Separate trusted-application role

The explicit `--role application` installer path is being integrated with the
new guarded trusted-application commands. It has no native acceptance yet.
The coding role remains the default. Select this role only for a separately
reviewed immutable application image containing the fixed ANV bootstrap and
`/application`, with the approved `org.anv.manifest.sha256` image label.
Build it without vault values, original dotenv files or keys.

After ordinary-owner import creates its authority, copy only the exact raw
32-byte `owner.pub` public authority and the separate application transport
PUBLIC key to the administrator. Retain independent checksums through the
trusted owner channel. The application installer accepts neither the owner
signer nor unlock key, selected values, source files or provider authentication.

```sh
/usr/bin/python3 -I packaging/install-worker.py \
  --role application \
  --binary /admin/reviewed/anv --binary-sha REVIEWED_BINARY_SHA256 \
  --image sha256:ALREADY_LOCAL_REVIEWED_APPLICATION_IMAGE_SHA256 \
  --transport-public-key /admin/application-transport.pub \
  --application-authority /admin/owner.pub \
  --application-authority-sha REVIEWED_RAW_PUBLIC_AUTHORITY_SHA256 \
  --application-manifest REVIEWED_APPLICATION_MANIFEST_SHA256 \
  --application-data-keys APP_A,APP_B \
  --listen-address 192.0.2.10 --port 2223
```

The data names are a sorted, case-unique, explicit public allowlist for later
owner approvals. Runtime loader, PATH, HOME and plugin-control names refuse.
The application role refuses online-policy arguments and keeps the fixed
offline `guarded-env-application-1` profile. Installation never approves a plan
or turns agent-written source/tests into a trusted application.

This role has distinct `/var/lib/anv-application-worker` binary/state,
`/etc/anv-application/worker.json`, `/etc/anv-application-ssh`, locked
`anvappworker` account, `/etc/sudoers.d/anv-application-worker`, and
`anv-application-worker.service`. Its only forced root command is
`trusted-app-worker /etc/anv-application/worker.json`. Coding profiles, keys,
configuration and work requests cannot be used as application authority.
It uses the same protected-file, unit/drop-in, account and activation checks;
all installation failures retain state. Add `--activate` only for explicit
start/enable. Transfer the returned exact public description, its checksum and
host-key pin to the owner through the trusted administrator channel.

The new config contains only immutable image/manifest, public authority and
data names. Selected values are resolved later, once, after the application
guard is ready; they do not enter installation or persistent daemon metadata.
Actual selected-only execution, original retention, output suppression and
normal retirement/cleanup need the complete native workflow acceptance.
This role does not qualify native-host application launch, VM/no-share,
Podman, crash recovery or an aggregate product gate.
