# Owner-built real Codex image and developer acceptance

These assets use the actual official Codex CLI, pinned to version 0.174.0 and
its published package integrity. They do not emulate a coding agent. ANV remains
MIT licensed; Codex is a separately acquired Apache-2.0 dependency. No image,
package or release is published by these scripts.

Prepare a fresh public-only build context, then explicitly build and retain its
immutable image ID:

```sh
python3 examples/online-agent/build_context.py amd64 /absolute/new-context --fetch
docker build --network=none --tag anv-codex-local /absolute/new-context
docker image inspect --format '{{.Id}}' anv-codex-local
```

`--archive /absolute/codex-0.174.0-linux-x64.tgz` verifies an already downloaded
package without fetching it. Use `arm64` and its corresponding pinned package for
an ARM64 context; that is a dependency pin, not native acceptance. Base acquisition
is an explicit owner build step. There is no runtime image pull or install
fallback. The final image copies the pinned Python filesystem into a scratch
stage to avoid inherited image environment/configuration. No project source,
vault, provider key, Docker config or host account is a build input.

The fixed `/usr/local/libexec/anv-codex-agent --task TASK` entry point expects
the admitted ANV online guard to provide a separately limited provider key at
`/anv-agent-auth/provider-key`. It never reads an exec stdin credential. Only the
fixed Codex login child receives that file as stdin; the coding process receives
`/dev/null`. HOME, CODEX_HOME and mutable auth/session state remain on the guard's
separate private memory filesystem, outside `/work`. Login diagnostics are
withheld. The limited provider credential is intentionally agent readable; it
must never be a project environment/vault credential. Provider account limits,
billing/model entitlements and spend controls are external prerequisites, not
facts ANV can infer from a key string or an owner attestation.

Codex uses its explicit **external-container deployment mode**, fixed in this
reviewed image as `--sandbox danger-full-access`, with automatic approval prompts
disabled. This selects Codex's inner policy; it changes no ANV capability,
seccomp, host mount, namespace, provider-auth separation or enforced network rule.
There is no retry with a weaker policy and no host execution fallback. The ANV
guard is the authoritative sandbox and must admit every launch. The wrapper
alone is not an attestation against an owner deliberately launching it elsewhere.
Analytics, feedback, OpenTelemetry export and web search are disabled in the
fresh fixed Codex configuration. The network policy is an explicit direct
IP/TCP allowlist, not a claim of exclusive authorization for a shared CDN host.

The reserved source-free task `ANV_ONLINE_CAPABILITY` performs a TLS handshake to
the first approved pinned address with the approved SNI, then runs a fixed public
Python marker through this same Codex binary's tool launcher. It sends no model
request and opens no provider-key file. Its exact marker is a setup capability,
never a real-agent positive or application-test result. Independent positive/
negative firewall tests are still required. Ordinary developer tasks require no
calculator fixture or special project file.

For an ordinary Linux developer, install the matching native ANV binary, import
the environment and stage the selected public project using the existing
original-preserving migration/signed projection commands. Create a private agent
profile with a reviewed immutable image and network policy, then launch it through
the explicit shared worker:

```sh
anv agent-profile /owner/new-agent.json codex /owner/limited-openai.key AUTH_SHA \
  /owner/network-policy.json POLICY_SHA sha256:IMAGE_SHA \
  'Edit and test this public application' --separate-limited-account
anv --remote-worker /owner/worker.json WORKER_PROFILE_SHA agent-work \
  /owner/new-agent.json AGENT_PROFILE_SHA project-work-changes /owner/owner.pub \
  /owner/snapshot SNAPSHOT_SHA sha256:IMAGE_SHA /owner/changes.json PLAN_SHA \
  /owner/new.patch
```

All owner, auth, profile, original and vault paths stay outside the projected
source. The worker must be independently administered and explicitly pinned;
client setup is not VM/no-share attestation. Native root operators can instead
use the explicit local `--runtime-state` path; the CLI does not elevate an owner.
The patch is exported for owner review and is not automatically applied.

The real synthetic acceptance driver accepts either backend:

```sh
python3 harness/online_agent_acceptance.py --binary /absolute/anv \
  --image sha256:IMAGE_SHA --policy /owner/network-policy.json --policy-sha POLICY_SHA \
  --auth-file /owner/limited-openai.key --auth-sha AUTH_SHA \
  --remote-worker /owner/worker.json --remote-sha WORKER_PROFILE_SHA \
  --output /absolute/new-private-evidence --real-codex --limited-account-attested
```

`--prepare-only` installs the supplied binary, imports a fresh synthetic dotenv,
checks retained originals and creates a signed public fixture/change plan without
reading provider auth or running an agent. It cannot satisfy online acceptance.
Missing real-account/backend prerequisites produce an explicit blocked receipt;
they never cause a scripted agent to stand in for Codex.

The real case asks Codex to edit and test a small Python app. It checks synthetic
project paths and inherited environment inside the online guard. The owner does
file-only replay of the single approved application patch, restores the ORIGINAL
signed test bytes, creates a fresh signed projection and retests in a NEW offline
verified guard with no agent-auth mount. Returned application/tests are never
executed on the host. Actual Codex stdout is not accepted as final test authority.
Safe phase/status/hash checkpoints are written before and after each command.
Raw agent streams and candidate patches remain private and must not be uploaded
automatically; the public receipt contains fixed marker classifications and
hashes, never provider auth, source contents or arbitrary agent output.
Readers must also require the actual driver's successful exit and successful
evidence publication; a readable success-shaped file alone is not acceptance.

These scripts currently have local public-asset, file-replay, installation/import
and source-free tool controls. Actual authenticated model edit/test and native
worker acceptance must run before claiming this workflow passed. macOS/Windows,
remaining architectures/profiles, interactive terminals, recovery and the full
cross-platform completion contract remain required; this example cannot replace
those gates or declare a finished product.

## Optional approved Node/npm cache

The default image remains the Python/Codex image above. For a Node application,
explicitly enable the existing guarded offline npm workflow in this same agent
image:

```sh
python3 examples/online-agent/build_context.py amd64 /absolute/new-node-context \
  --fetch --node-cache examples/online-agent/npm-cache.lock.json
docker build --network=none --tag anv-codex-node-local /absolute/new-node-context
docker image inspect --format '{{.Id}}' anv-codex-node-local
```

Use `arm64` for the matching native builder. This mode adds digest-pinned public
Node/npm tooling and a raw, integrity-checked approved archive inventory. It
does not execute Node, npm, install hooks or dependency code during preparation.
It never extracts dependency tarballs on the host. The final scratch image still
has only the canonical PATH in its environment. Retain and review the new
immutable image ID before using it in the worker and agent profiles; runtime
launches never pull an image or fetch registry dependencies as a fallback.

The supplied approved list contains the public ISC-licensed `semver@7.7.3`.
It is an example approval, not a claim that arbitrary approved code is safe.
Owners can supply another reviewed `anv-approved-public-npm-cache-1` JSON file
with the fixed-format digest-pinned official `node_base` and a `packages` list.
Each package entry must contain exactly `name`, `version`, `url`
and npm's canonical `sha512-...` `integrity`. URLs must be the exact public
`https://registry.npmjs.org/NAME/-/BASENAME-VERSION.tgz` URL. Names may be scoped;
versions are explicit release/prerelease versions. Duplicate identities, other
hosts, credentials, redirects, local/git/workspace/alias package sources and
unknown fields refuse. Add every locked transitive registry dependency to this
approved inventory before building. Approval changes require a new image and
owner review; the agent cannot expand the image's inventory.

Limits are 16 approved entries, a 64KiB approval manifest, 8MiB per compressed
archive and 32MiB total archive bytes. Fetch uses normal TLS without inherited
proxy/auth configuration, 15-second socket bounds and a 120-second acquisition
deadline checked between operations. Existing guest filesystem, memory,
process, time and output limits still apply. Archives can exceed those guest
limits when expanded and will then fail; archive approval does not waive quotas.
For offline owner preparation, use `--archive CODEX_TGZ --node-cache APPROVED_LOCK
--npm-archives DIRECTORY` instead of `--fetch`. That directory supplies only the
explicit approved raw files, named `SHA512_HEX.tgz`; no host npm cache is copied.

Inside a normally admitted coding session, ask the actual agent to run:

```sh
/usr/local/bin/anv-npm-ci --test
```

The helper verifies every image archive and binds package-lock v3 resolved URLs
and integrity values to the approved inventory. This first cache path supports
a flat locked registry tree of at most 16 packages; nested multiple-version
trees, workspace/file/git/alias dependencies, private/online registries and
project `.npmrc` files refuse. The earlier
[selected local-source example](../dependencies/README.md) remains separate.
No user/global host config, inherited npm/provider variables or host cache is
used. Every invocation creates a fresh private cache, empty config files, HOME
and temporary directory under the guest's reserved `/work/.anv-home`.

Cache seeding and `npm ci` stay offline with scripts disabled by default.
`--test` explicitly executes the untrusted project's `test` script while
skipping `pretest`/`posttest`. To explicitly permit install hooks and pre/post
test hooks, use `anv-npm-ci --allow-scripts --test`; this changes no network or
sandbox rule. All such code runs only inside the existing guard. The helper's
UID/path checks are convenience refusals, not a replacement for guard admission.
An agent can already execute arbitrary guest code. Installed packages, cache
and config remain disposable and do not become an owner patch automatically.

The public `project-node` version-policy application is runnable with this
tooling. A fresh acceptance harness performs signed synthetic environment
import/projection, install/test, explicit lifecycle execution and a real npm
empty-cache `ENOTCACHED` refusal through the existing guard:

```sh
python3 harness/online_dependency_acceptance.py --binary /absolute/anv \
  --binary-sha BINARY_SHA --image sha256:IMAGE_SHA \
  --remote-worker /owner/worker.json --remote-sha WORKER_PROFILE_SHA \
  --output /absolute/new-npm-evidence
```

An independently authorized native root operator may instead pass
`--runtime-state /absolute/new-runtime` without the remote options. The driver
never elevates. A root invocation requires the new output beneath protected
root-owned ancestors, such as `/var/lib/anv-npm-acceptance`; it retains failed
state and never adopts or repairs an existing output directory.
Upload only `public-npm-acceptance.json`; the `private` subtree
contains guest streams and retained synthetic owner/runtime state. Tests run
inside ANV; the owner performs only byte/identity and exact patch comparisons.
This is a new acceptance path pending actual native execution, not a real-model
or full-product positive. The remaining dependency compatibility profiles and
the original completion contract remain required.
