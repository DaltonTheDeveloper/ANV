# Common backend admission and current discovery

The common `backend-check-changes` command now has an experimental explicit
Podman profile/runtime-state route using only fixed generated public text and
the existing finite owner path. It grants no new backend, cleanup or recovery
authority. Actual new native acceptance is pending; Docker behavior is unchanged.
Read [backend check usage and limits](../BACKEND_CHECKS.md).

The mandatory product requires equivalent actual Docker and Podman enforcement
on Linux, macOS, Windows and WSL2, on both required architectures. Existing
production execution remains Linux Docker only. No Podman/VM/online support is
enabled by a discovery test, and none of the80 gates is waived.

The service-provisioning increment is described in PODMAN_SERVICE.md:
explicit rootful Linux operator, private pinned configuration/tools/storage,
foreground lease and durable unresolved-start block. At dfab641, actual native
Linux amd64+arm64 readiness/lifecycle/effective-control tests pass in045 and
bounded independent implementation review044 is complete. It does not enable
Podman Work/Trusted; full native/backend/VM/online gates remain incomplete.

The follow-up read-only `podman-service-check` authenticates the actual Unix HTTP
request connection and pins the provision/attempt/lease/socket/peer identity.
Actual Linux amd64+arm64 request checks pass (bounded review049, actual050/055).
At `2d69d6d`, the internal known-CID host-kernel component also passes running/frozen
and permissive/observer-namespace/volume-mode refusal controls on both Linux
architectures (bounded review053, actual055); six-native candidate bytes verify
in056. This transport is not a runtimeClient or workspace/recovery selector.
Closed mutating operations, full pre-start policy and Work/V2 journal integration
remain prerequisites for that admission. See PODMAN_WORKSPACE.md for exact scope.

The first implementation introduces a closed runtimeClient interface with a
Docker adapter. A transaction retains its selected executable/config/client for
ordinary operations and background cleanup. Docker parsing explicitly requires
memory/CPU/process limits and present false-valued privilege/namespace fields.
Cleanup checks transaction ownership and an already known ID, then removes the
immutable ID; an interrupted create can resolve only its exact labelled name.
There is still no production Podman selector or common backend recovery journal.
An opt-in Docker workspace journal/recovery increment is described in RECOVERY.md;
its hosted Docker and six-native state/lease/CLI checks pass in040–041. It does
not admit Podman or complete common backend recovery.

The staged Podman4.9.3 pre-start metadata parser is separate from Docker. It
checks required field presence/types, exact container/image/transaction/runtime,
resource/namespace/capability/environment policy and exact named tmpfs mounts.
It rejects duplicate JSON keys, additional data, excessive nesting and foreign
or host-backed volume metadata. Historical actual amd64/arm64 captures exercise
it in unit tests; discovery also runs it against the current job's real response.
This parser does not attest the service configuration or effective kernel state,
does not accept project inputs and is not a production backend selection.
Discovery precompiles that acceptance binary before starting its15s-idle service,
so cold compilation cannot expire the service while its resources await cleanup.
The optional --managed-service fixture instead starts the actual ANV supervisor
with its explicit time=0 child service. That report binds the actual private
containers.conf digest to the provision and records verified direct-child argv.

`anv backend-check IMAGE_SHA256` exercises the current Linux Docker workspace
with generated public text and fixed sleep/tar operations, validates the result
and requires cleanup. It reads no snapshot/project/original/vault/key, takes no
key-file option and never prints data values. It is not complete backend/agent
acceptance. Images still require owner review and preinstalled sleep/tar tools.

The common client must carry an immutable backend and transport identity through
every operation, including cleanup contexts and a private nonsecret transaction
recovery journal. A context value alone is insufficient: existing cleanup uses
independent background contexts. Cleanup must match the exact transaction label,
inspect immutable container IDs and remove only those IDs and their exact owned
memory volume. Missing/changed service identity must refuse recovery; no prune,
broad name deletion, silent daemon switch or host execution fallback is allowed.

Docker V1 owner approvals remain Docker-only. A different backend/transport must
use an explicit new signed protocol version/domain, binding actual service/VM
identity and the full requested policy. Workspaces never accept vault keys or
project values. Native application injection is a distinct owner protocol.

Podman admission must control SERVER configuration, not just sanitize its client.
The service must use controlled containers.conf, empty auto-mount and hook sources,
fixed trusted OCI runtime/seccomp defaults, no ambient credentials/proxies, and
explicit storage/run roots. A socket path alone does not prove those properties.
Backend-specific inspect adapters must require field presence/type, reject
unsupported or conflicting settings and check effective resources before intake.

`harness/podman_discovery.py` is an initial synthetic native Linux CI fixture.
It starts a dedicated empty rootful service with explicit configuration and no
inherited owner credentials, using sudo only as the hosted test administrator.
Product code never invokes sudo. It builds a public scratch image and checks
positive writable/network controls, actual UID/capabilities/NNP/seccomp/namespaces,
CPU/memory/process bounds, a new bounded tmpfs volume, freezing and edit/subprocess
output. It separately probes direct frozen archive copy and a strict read-only
peer exporter while the writer stays frozen. The latter is a potential backend
transport, not permission to copy from a live writer. Failed controls make the
discovery job fail; reports retain exact commands and observed metadata.

Rootful does not attest rootless. Linux does not attest a desktop VM, WSL2 or
another architecture. Native macOS/Windows VM profiles must pin host executable
trust, native guest architecture, service generation/SSH identity and dedicated
no-share VM configuration, and prove equivalent actual isolation. Do not inherit
project SSH/config/credential agents or expose engine sockets, host homes/repos,
private vaults or retained originals to untrusted code.

Actual discovery at40dbb9d passed on both native Linux architectures with Podman
4.9.3. It required Podman's named-volume `nocopy` option and explicitly fixed
HOME/HOSTNAME because Podman synthesizes them after clearing default variables.
Raw observations and exact scope are in evidence031. Those facts guide a future
strict Podman adapter; the Docker inspect schema is not reused for Podman.

To reproduce this discovery, use a disposable native Ubuntu24.04 amd64 or arm64
VM with Podman4.9.3 at /usr/bin/podman, Go1.27.4 on PATH, Python3, public system
tar/sleep/sh+ldd, crun or runc, cgroup-v2 resource/freezer support and passwordless
sudo for this synthetic fixture's administrator. It starts a separate empty
rootful service with private storage; it does not attach to an existing engine.
Do not run the fixture against owner projects or give it project credentials.

```sh
python3 harness/podman_discovery.py amd64 /tmp/anv-discovery-report-amd64
# On a native ARM64 VM, use arm64 and a new output directory instead.
```

The output directory must not exist. discovery.json records commands, actual
capability results and cleanup status; profile-input.json contains only generated
fixture metadata and independently recorded identities for the compiled parser
acceptance. Success is explicitly discovery-only. A failed cleanup retains the
exact fixture for administrator inspection; no unrelated prune is permitted.
Product code never invokes sudo. Rootless and desktop-VM prerequisites will be
recorded with their implementation and actual native tests; they are unsupported
until then, and this command cannot complete their release gates.

For actual controlled-product-service discovery and lifecycle instructions, see
[PODMAN_SERVICE.md](PODMAN_SERVICE.md). Current evidence055 includes both manual
and product-managed service/kernel tests on each Linux architecture;056 separately
verifies downloaded native artifacts. A ready administrator service is a setup
primitive, not permission to pass projects/authentication to Podman Work.

The early independent design review is recorded separately in evidence030.
It is not runtime or final-product certification. Discovery results, production
implementation, final independent review and full native/online gates remain
distinct. Missing freezer, seccomp, resources, private namespaces, controlled
service configuration or effective frozen export always refuses before source
or authentication intake.

Atb28f95a, the internal fixed source-free Libpod resource lifecycle also passes
actual rootful Linux amd64+arm64 tests (review059, actual061, artifacts062).
Creation, ownership refusals, authenticated running/frozen transitions and exact
container/volume removal are verified within that scope. It adds no public
Podman coding session, project/auth input, exec/archive or recovery selector.
Common Work and V2 journal integration, native VM/WSL2 and online/full-product
gates remain mandatory. First626removal failures remain failed in060.
