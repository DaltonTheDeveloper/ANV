# Run an approved application with selected environment values

This development path runs an owner-reviewed application inside a separate
native Linux Docker worker. The ordinary owner keeps the vault, signing key,
unlock file and original dotenv on the owner system. Only explicitly approved
names reach the guarded application, after source-free admission. Coding-agent
work receives none of these values.

The implemented first profile is `guarded-env-application-1`: offline networking,
an already-local immutable image, `/application`, read-only root, no source or
input files, closed application stdin, discarded stdout/stderr and no returned
files or artifacts. Actual native application acceptance is **pending** until a
successful new job and its public receipt are verified. This guide is not a
finished-product or deployment qualification.

The example below uses the public synthetic probe. It demonstrates the actual
owner/admin commands without using real credentials. The complete image and
application code require owner review; an agent-written manifest, passing tests
or an image label does not establish that trust.

## 1. Build and review public inputs before creating values

On a trusted native Linux builder/worker, use the repository's reviewed Go
toolchain. Choose the actual worker architecture, `amd64` or `arm64`. Supply a
fresh absolute build directory outside every owner-private directory:

```sh
ANV_APP_ARCH=amd64
ANV_APP_BUILD=/absolute/fresh/application-build
mkdir -m 700 "$ANV_APP_BUILD"
mkdir -m 700 "$ANV_APP_BUILD/docker-config"

CGO_ENABLED=0 GOOS=linux GOARCH="$ANV_APP_ARCH" go build -mod=readonly -trimpath \
  -o "$ANV_APP_BUILD/bootstrap" ./cmd/anv-application-bootstrap
CGO_ENABLED=0 GOOS=linux GOARCH="$ANV_APP_ARCH" go build -mod=readonly -trimpath \
  -o "$ANV_APP_BUILD/application" ./examples/trusted-application/probe

python3 examples/trusted-application/build_context.py \
  --bootstrap "$ANV_APP_BUILD/bootstrap" \
  --bootstrap-sha "$(sha256sum "$ANV_APP_BUILD/bootstrap" | cut -d ' ' -f1)" \
  --application "$ANV_APP_BUILD/application" \
  --application-sha "$(sha256sum "$ANV_APP_BUILD/application" | cut -d ' ' -f1)" \
  --architecture "$ANV_APP_ARCH" --output "$ANV_APP_BUILD/context"

docker --config "$ANV_APP_BUILD/docker-config" --host=unix:///var/run/docker.sock \
  build --network=none --iidfile "$ANV_APP_BUILD/image.id" "$ANV_APP_BUILD/context"
ANV_APP_IMAGE=$(cat "$ANV_APP_BUILD/image.id")
ANV_APP_MANIFEST=$(sha256sum "$ANV_APP_BUILD/context/application-manifest.json" | cut -d ' ' -f1)
```

Review and retain the image ID and exact manifest digest. The builder copies
only the two SHA-pinned static Linux binaries and public metadata; it does not
execute the application. The scratch image has canonical PATH only, no
Entrypoint/Cmd, UID/GID 65534 and cwd `/`. Its
`org.anv.manifest.sha256` label is an owner association, not automatic build
provenance. [Probe and bootstrap details](../examples/trusted-application/README.md)
describe the exact public inputs and limits.

There must be no dotenv, vault, key, selected value, private profile or project
source in this context. Generate the per-run example values only **after** this
image exists. Runtime execution never pulls an image or downloads application
code. A matching ELF header or cross-build alone is not native acceptance.

## 2. Ordinary owner: initialize and import, retaining originals

Use an installed matching native ANV candidate. Run this section as the ordinary
owner, outside any agent, with fresh absolute owner-private paths:

```sh
umask 077
ANV_CLI=/absolute/path/to/anv
ANV_APP_OWNER=/absolute/fresh/private-application-owner
mkdir -m 700 "$ANV_APP_OWNER"
"$ANV_CLI" vault-init "$ANV_APP_OWNER/vault"
"$ANV_CLI" owner-init "$ANV_APP_OWNER/vault"
"$ANV_CLI" keygen "$ANV_APP_OWNER/unlock.key"
```

`owner-init` creates the separate owner signing authority. Raw `import` does not
create it. The unlock file contains 32 random raw bytes; it is not a password.
Keep it separate from encrypted backups and never pass its contents in argv or
environment variables.

Create only the public probe's synthetic data, without printing it:

```sh
python3 - "$ANV_APP_OWNER" <<'PY'
import json, os, secrets, sys
from pathlib import Path
root=Path(sys.argv[1])
challenge=secrets.token_hex(16)
values={
    'APP_A':'ANV synthetic A\nchallenge='+challenge+'\r\nmultiline=α雪🙂\n',
    'APP_B':'ANV synthetic B\r\nchallenge='+challenge+'\nmultiline=β水🚀\r\n',
    'APP_UNSELECTED':'ANV unselected synthetic '+secrets.token_hex(32),
}
for name,raw in [
    ('original.env',''.join(k+'='+json.dumps(v,ensure_ascii=False)+'\n' for k,v in sorted(values.items())).encode()),
    ('challenge.txt',(challenge+'\n').encode()),
]:
    fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as output:output.write(raw)
PY

"$ANV_CLI" --key-file "$ANV_APP_OWNER/unlock.key" import \
  "$ANV_APP_OWNER/original.env" "$ANV_APP_OWNER/vault" "$ANV_APP_OWNER/project.anv"
set -C
"$ANV_CLI" trusted-app-keygen "$ANV_APP_OWNER/application-transport.json" \
  > "$ANV_APP_OWNER/application-transport.pub"
sha256sum "$ANV_APP_OWNER/vault/owner.pub" "$ANV_APP_OWNER/application-transport.pub"
```

The synthetic formulas are publicly derivable, not real credentials or a
cryptographic hiding test. Import keeps `original.env`; `project.anv` contains
inert references, not resolved values. Keep all original/private files. Do not
stage them, transport keys or profiles into a coding-agent workspace.

Check each command before continuing; a refusal retains state rather than
authorizing a retry over existing files. The new application transport key has
its own domain. Do not reuse an agent
`remote-keygen` key/profile or a legacy Docker V1 approval.

## 3. Administrator: explicitly enroll the application role

The administrator needs only the owner's raw 32-byte `vault/owner.pub` and
`application-transport.pub`. Transfer copies through the established trusted
administrator channel and verify their retained owner-provided pins. Never
transfer `owner.key`, `unlock.key`, the vault, dotenv or application values.

On the dedicated native Linux worker, use a trusted native ANV binary and its
independently verified SHA256. The example listens on loopback for an owner on
the same host. A remote owner needs an administrator-chosen reachable endpoint
and explicitly transferred host pin; the client performs no discovery or
elevation.

Run the installer as the authorized administrator, with absolute paths and
retained pins substituted below:

```sh
sudo -n /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
  /usr/bin/python3 -I /absolute/reviewed/ANV/packaging/install-worker.py --role application \
  --binary /absolute/reviewed/anv --binary-sha REVIEWED_ANV_SHA256 \
  --image "$ANV_APP_IMAGE" \
  --transport-public-key /absolute/admin/application-transport.pub \
  --application-authority /absolute/admin/owner.pub \
  --application-authority-sha OWNER_PUBLIC_SHA256 \
  --application-manifest "$ANV_APP_MANIFEST" --application-data-keys APP_A,APP_B \
  --listen-address 127.0.0.1 --port 2223 --activate
```

This explicitly installs and enables a persistent service. It requires the
documented protected OpenSSH/systemd/Docker prerequisites, including protected
`/run/sshd`; it does not repair existing installations. The separate role uses:

- account `anvappworker`, service `anv-application-worker.service`;
- `/etc/anv-application/worker.json` and `/etc/anv-application-ssh`;
- `/var/lib/anv-application-worker` for its protected binary/state/description;
- only the fixed `trusted-app-worker /etc/anv-application/worker.json` route.

There is no online policy for this offline application role. The installer's
public result includes the exact endpoint/user, host-key wire base64 and
description digest. Installation alone is not an application execution check.
Existing names, configuration or partial installation state refuse and remain
for administrator inspection; do not rerun as an update or delete them blindly.

The administrator obtains the exact public description with:

```sh
sudo -n /var/lib/anv-application-worker/bin/anv \
  trusted-app-describe /etc/anv-application/worker.json
```

Transfer its exact canonical bytes without adding a newline, their SHA256 and
the installer's `host_key_wire_base64` through the trusted channel. Verify the
description digest against the installer's result. No server-observed key or
description becomes trusted automatically.

## 4. Ordinary owner: pin the role, review and approve one plan

Store the administrator's exact description as a fresh owner-private 0600 file,
`$ANV_APP_OWNER/description.json`. Retain its digest and host-key pin. These are
public identities, not selected values:

```sh
ANV_APP_DESCRIPTION_SHA=ADMINISTRATOR_DESCRIPTION_SHA256
ANV_APP_HOST_KEY=ADMINISTRATOR_HOST_KEY_WIRE_BASE64
ANV_APP_IMAGE=sha256:REVIEWED_IMAGE_SHA256
ANV_APP_MANIFEST=REVIEWED_MANIFEST_SHA256
ANV_APP_PROFILE_SHA=$("$ANV_CLI" trusted-app-profile \
  "$ANV_APP_OWNER/application-profile.json" "$ANV_APP_OWNER/application-transport.json" \
  127.0.0.1:2223 anvappworker "$ANV_APP_HOST_KEY" \
  "$ANV_APP_OWNER/description.json" "$ANV_APP_DESCRIPTION_SHA")

ANV_APP_CHALLENGE=$(cat "$ANV_APP_OWNER/challenge.txt")
ANV_APP_PLAN_SHA=$("$ANV_CLI" trusted-app-plan \
  "$ANV_APP_OWNER/vault" "$ANV_APP_OWNER/application-profile.json" "$ANV_APP_PROFILE_SHA" \
  "$ANV_APP_IMAGE" "$ANV_APP_MANIFEST" APP_A "$ANV_APP_OWNER/application-a.plan" \
  /application --case A --challenge "$ANV_APP_CHALLENGE")
"$ANV_CLI" trusted-app-review "$ANV_APP_OWNER/application-a.plan" "$ANV_APP_PLAN_SHA"
```

Stop and inspect the ASCII-only JSON review and retained digest. Review the
whole image, exact argv, selected names, actual private root/authority/vault
generation, worker/config/machine/boot binding, profile, expiry and output policy.
The display escapes control/non-ASCII text; underlying canonical approval bytes
and hashes do not change. Multiple selected names must already be sorted and
case-unique, such as `APP_A,APP_B`; there is no wildcard or automatic sorting.
The core rejects known runtime/loader names such as PATH, HOME and LD_*.
Administrator and owner review must additionally choose only application data,
never a loader or plugin configuration control.

Only after that owner review, explicitly sign this exact digest:

```sh
"$ANV_CLI" trusted-app-approve "$ANV_APP_OWNER/vault" \
  "$ANV_APP_OWNER/application-a.plan" "$ANV_APP_PLAN_SHA" "$ANV_APP_OWNER/application-a.signature"
```

The new signature is a private exclusive file. The printed digest identifies
that signature file; it does not replace the signature path in the run command.
The agent must never approve, access the signer or inherit signing/unlock handles.

## 5. Run with a lazy explicit unlock file

```sh
"$ANV_CLI" trusted-app-run "$ANV_APP_OWNER/vault" \
  "$ANV_APP_OWNER/application-profile.json" "$ANV_APP_PROFILE_SHA" \
  "$ANV_APP_OWNER/application-a.plan" "$ANV_APP_OWNER/application-a.signature" \
  "$ANV_APP_OWNER/unlock.key"
```

Do not prepend global `--key-file` or pipe key bytes to this command. This route
ignores ordinary stdin. It opens the explicit private unlock file lazily only
after the same pinned connection has admitted a fresh source-free guarded
bootstrap and returned the exact bound Ready. Only then are the approved named
values resolved and delivered through the separate bounded value frame.

Neither the unlock key, private signer nor unselected values are sent. Selected bytes
never become host argv/environment, image/build inputs, daemon Config.Env, an
env file or a plaintext transport temporary file. The application receives only
the fixed PATH plus selected data names. It has null stdin/stdout/stderr and no
returned file map. Expect no application console output.

Interpret all three channels together:

| Owner exit | Meaning |
|---|---|
| `0` | Fully finalized success; exact `guarded trusted application completed: succeeded; output discarded` footer, empty stderr. |
| `2` | Fully finalized checked application-false boolean; exact `guarded trusted application completed: failed; output discarded` footer, empty stderr. This is an owner classification, never the application's numeric exit status. |
| `1` | Refusal or unknown/late failure. It cannot qualify completion, even if a footer was already written. Retain state; do not infer cleanup from an error or partial output. |

The approval attempt is durably spent before the first connection/allocation
attempt. Refusal, lost reply and known application failure do not make it
reusable. Create and review a fresh plan/signature for another attempt. Plans
expire within 15 minutes; changes to the root/generation, worker, image, argv or
policy require fresh review. There is no automatic retry or recovery authority.

For the B-only positive, create a separate new plan selecting `APP_B` and argv
`/application --case B --challenge "$ANV_APP_CHALLENGE"`, review it and approve
it independently. It must not inherit the A approval or receive `APP_A`.

## Provider-free native acceptance

After the coherent implementation/workflow changes are committed, the current
`reviewed-workspace` manual workflow exposes:

```sh
gh workflow run reviewed-workspace.yml --ref feat/anv-v0.1-verification \
  -f run_trusted_application_only=true -f worker_architecture=amd64
```

Choose `arm64` for its separate native run; keep all other mode flags false.
This guide does not dispatch either job. Actual application-native results are
pending until new receipts arrive; mocks, cross-builds, a canceled job or an old
artifact cannot qualify them.

The selected job builds both public images before creating synthetic values,
executes ordinary-owner import/profile/plan/review/approval, requires A-only and
separately approved B-only positives plus wrong/missing-A negatives, and checks
retained original bytes/native identities. A separate coupled native guard
control holds original app/init/child identities and observes actual child
liveness before and after same-backend agent path/env/process/socket probes.
It does not infer overlap from a hold timer or discarded application output.
These two scopes remain explicit; this is not a funded coding-agent/model test.

The artifact is `trusted-application-owner-workflow-linux-ARCH`. Only
`/var/lib/anv-trusted-application-acceptance/public-trusted-application-acceptance.json`
is uploaded. Private owner/admin state and raw streams are not uploaded. Require
the successful producer job as well as strict verification of the public leaf;
a success-shaped JSON file alone is insufficient.

Native-host application launch, Podman application execution, VM/no-share
properties, general application recovery/uninstall, the remaining owner and
architecture/profile matrix and aggregate product gates remain pending or
unsupported. Legacy V1 `plan`/`approve`/`trusted-run`, agent work and their
profiles/keys/receipts cannot be converted into this new application authority.
Original data is retained, and this profile does not declare the full product
complete.
