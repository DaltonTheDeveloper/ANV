# Install a local dependency inside the coding sandbox

This example stages a public JavaScript project and its reviewed local package.
Inside the disposable workspace, npm installs the package offline, a Node
subprocess uses it, and the scripted task edits, creates and deletes text files.
ANV exports a patch for separate owner review. Installed packages and caches are
temporary workspace data; they are not exported or mounted from the host.

Eight signed/legacy saved-plan install/cache-miss cases pass on actual native
AMD64/ARM64 at the [recorded source](../../harness/evidence/165-164-dependency-results.json).
Current-source freshness and full-product acceptance remain separate.
The usable runtime scope remains experimental native rootful Linux
Docker. This does not qualify Podman, desktop VMs, WSL2, online registries or real
Codex/Claude authentication. Those remain required by the full-product contract.
The existing scoped Podman commands are documented separately; this npm example
has no new Podman acceptance yet.

## Run the synthetic example

Use a native ANV candidate and an already authorized native rootful Linux
operator, outside any coding agent. The owner prepares the image and selected
source. ANV does not elevate, pull an image or enable networking as a fallback.
The rootless Docker available in some development environments is not admitted
by the existing reviewed-change guard.

```sh
# Run from the ANV checkout as the authorized native root operator.
ANV=/absolute/path/to/native/anv
DEMO_ROOT=$(mktemp -d)
mkdir -m 700 "$DEMO_ROOT/docker-config"

# Explicit owner setup may acquire the public Node base. Review the Dockerfile,
# resolved base and resulting image; the guest receives the immutable image ID.
env -i PATH=/usr/local/bin:/usr/bin:/bin docker \
  --config "$DEMO_ROOT/docker-config" --host=unix:///var/run/docker.sock \
  build --network=none --tag anv-offline-node examples/dependencies
IMAGE_ID=$(env -i PATH=/usr/local/bin:/usr/bin:/bin docker \
  --config "$DEMO_ROOT/docker-config" --host=unix:///var/run/docker.sock \
  image inspect --format '{{.Id}}' anv-offline-node)

SNAPSHOT_DIGEST=$("$ANV" stage examples/dependencies/project "$DEMO_ROOT/snapshot" \
  package.json main.cjs obsolete.txt task.cjs network.cjs \
  vendor/helper/package.json vendor/helper/index.cjs)
PLAN_DIGEST=$("$ANV" change-plan "$DEMO_ROOT/snapshot" "$SNAPSHOT_DIGEST" \
  "$DEMO_ROOT/plan.json" created.txt obsolete.txt)
"$ANV" runtime-init "$DEMO_ROOT/runtime"

# Inspect the snapshot/plan and retain both printed digests before running.
WORK_DIGEST=$("$ANV" work-plan "$DEMO_ROOT/work.json" \
  --runtime-state "$DEMO_ROOT/runtime" work-changes \
  "$DEMO_ROOT/snapshot" "$SNAPSHOT_DIGEST" "$IMAGE_ID" \
  "$DEMO_ROOT/plan.json" "$PLAN_DIGEST" "$DEMO_ROOT/review.patch" \
  /usr/local/bin/node /work/task.cjs install)
"$ANV" work-plan-check "$DEMO_ROOT/work.json" "$WORK_DIGEST"
"$ANV" work-run "$DEMO_ROOT/work.json" "$WORK_DIGEST"
```

Review `review.patch` separately. Expected changes are `before` to `after` in
`main.cjs`, creation of `created.txt`, and deletion of `obsolete.txt`. The selected
owner source remains unchanged. This scripted task demonstrates the workflow;
it is not an online model or a substitute for real-agent acceptance.

For real migrated projects, use `project-stage`, `project-change-plan` and
`project-work-changes` with the separately pinned owner public key as described
in the [user guide](../../docs/USER_GUIDE.md). Keep originals, vault/key files,
owner state and authentication outside the snapshot and the agent. Select only
reviewed public dependency sources; never stage `.npmrc`, registry tokens,
credentials, home directories, host caches or package-manager sockets.

## Installer policy and limits

The substantive installation is the existing `npm install` command inside the
sandbox. The example uses a declared `file:vendor/helper` dependency, no registry
operand, explicit `--install-links` to install an ordinary package copy, and
`--offline --ignore-scripts --no-audit --no-fund --package-lock=false --no-save`.
Both npm configuration files are explicit empty private files; HOME, temporary
files and cache stay under `/work`. The tools are preinstalled in the reviewed
image; this dependency is installed at task time from selected source.

The task first runs the same synthetic root and dependency lifecycle hooks in a
separate guest scratch control, then verifies those hooks do not run during the
ignored-script install. `--ignore-scripts` is an installer choice. An agent can
execute code directly, and imported dependency code remains arbitrary untrusted
guest code under ANV's existing sandbox.

The `missing` task requests a synthetic registry-only package with a fresh private
cache. npm must refuse with `ENOTCACHED`; the task reports that expected refusal
and exits0, allowing ANV to export an empty patch after normal cleanup. This is
an installer refusal test, not an ANV guard-failure recovery test.

The example's final image starts from `scratch` and copies the public Node
filesystem, retaining only the single canonical PATH in image metadata. Direct
use of the original Node image would inherit other environment keys and is
correctly refused by ANV. Record actual Node/npm versions and review the final
immutable image ID; a tag alone is not runtime authorization.

Original limits remain:128 selected/candidate paths,1MiB per file,16MiB selected
input,128MiB disposable filesystem,256MiB memory and existing process/time/output
bounds. Large dependency trees, binary dependency transport and registry downloads
are outside this example. Online policies, separately limited agent auth, portable
backends and the complete cross-platform attack matrix remain unfinished.

Native acceptance is runnable from a clean checkout on each dedicated native
rootful Linux AMD64/ARM64 runner:

```sh
ANV_DEPENDENCY_EVIDENCE_DIR=/absolute/new/evidence bash harness/dependency_workspace.sh
```

The harness preserves existing source-free native controls, then tests both
legacy and signed snapshots. A synthetic same-image Node network canary reaches
the owner test server in an explicit network-enabled control, remains unreachable
inside ANV's offline workspace, and is checked reachable again after each case.
No project or authentication values enter that canary. Evidence records source,
native OS/architecture, image/binary/tool hashes and versions, actual results,
manual patch application, originals and exact resource sets. Failed runs remain
failures; retain their owner runtime/profile state for diagnosis.
