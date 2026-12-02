# Controlled Podman service provisioning

This increment provisions an explicit rootful Linux Podman4.9.3 service. It is
separate from workspace admission: production Work/Trusted still select Docker,
and full product/backend/VM/online gates remain BLOCKED. Local parser/filesystem
tests are not daemon or kernel proof. At source dfab641, actual provisioning,
lifecycle and effective-control discovery pass on native Linux amd64 and arm64
(evidence045); bounded independent implementation review044 is complete.
Neither completes full-product/native-VM/online acceptance.

The operator runs ANV outside agents as root on a trusted native Linux amd64 or
arm64 host. Product code never invokes sudo or changes identity. This first
provisioner does not support rootless or native macOS/Windows/VM transports.
Those remain mandatory work. Use a trusted ANV binary; do not elevate an agent or
agent-modifiable application. These ANV provisioning commands accept no
project/source/key/auth arguments. The underlying Podman API retains full trusted
administrator authority; its socket must never be exposed to an agent.
Container/agent execution remains unadmitted until its separate verified
client, capability and recovery paths exist.

Prerequisites are root-owned, non-writable system Podman4.9.3 at /usr/bin/podman,
conmon at /usr/bin/conmon, crun or runc at its fixed /usr/bin path, and the default
seccomp JSON at /usr/share/containers/seccomp.json. Their native identities and
hashes are pinned. Filesystem ACL/identity/local-POSIX checks must work. Service
readiness additionally requires native matching architecture, cgroup-v2/cgroupfs,
seccomp and the exact configured private graph/run/runtime paths. This readiness
does not attest container isolation; actual kernel/freezer tests remain separate.

Fresh tool-hash streaming has bounded component qualification atb60adf6
(reviews103-104, native results105, artifact/replay106). Provisioning
still retains original bytes for seccomp validation/copy; revalidation streams
the same fresh standard SHA256 through a fixed64KiB buffer. Both paths share the
unchanged trusted-parent/secure-open/stat/permission/128MiB-size/native-identity
checks, and both read through EOF or128MiB+1, refusing errors/oversize. No result
is cached, no caller or time budget is removed, and this is no atomic file-change
proof. Actual selected-tool full/profile/stream parity and wrong expected hashes
pass on both native architectures twice, with complete prior backend regressions.
This does not qualify full provider faults, public Work/recovery or VM/WSL2 paths.

The profile's parent must already be operator-private. Its ancestors must belong
to the operator or root and must not be writable except through a trusted sticky
directory. A rootful profile cannot be placed inside a less privileged user's
mutable directory. Use a short absolute ASCII path; the complete native Unix
socket name must fit the100-byte bound. No symlink alias or existing directory
is adopted/repaired. As the explicit administrator, for example:

```sh
install -d -m 700 /var/lib/anv-services
anv podman-service-init /var/lib/anv-services/test
anv podman-service /var/lib/anv-services/test
```

The new read-only `anv podman-service-check PRIVATE_PROFILE` command uses a direct
Unix API connection. It checks SO_PEERCRED on that same connection before sending
the HTTP request, binds the peer PID/birth/executable/argv and private socket to
the active provision/attempt/lease, bounds version/info output and refuses
redirects, proxies or changed identity. It exposes no arbitrary API, project,
key, image or auth input and does not admit Work/Trusted/recovery. Actual native
Linux amd64+arm64 request checks pass (review049, actual050/current055). Internal
known-CID kernel/resource/PID/freezer measurement now also passes actual rootful
Linux controls at `2d69d6d` (review053, actual055). The public command exposes only
version/info; no arbitrary CID probe is added. Changed-expectation tests do not
prove live service replacement. Mutating operations, strict pre-start policy and
common Work/journal integration remain required before workspace admission.
See [workspace admission plan](PODMAN_WORKSPACE.md) for the remaining work.

The second command stays in the foreground. Its status identifies the supervisor
and direct service PIDs for the operator. It binds only the private Unix socket
under that profile. There is no TCP listener, telemetry, account or cloud service.
No image is pulled and no project is mounted or copied by these commands.

Initialization creates a new private profile with a persistent random provision
generation, native root/lease/role identities and exact config hashes. Storage,
run root, cwd, HOME, authentication/registries settings, empty hooks/auto-mounts,
OCI runtime/conmon and a private copy of the pinned seccomp policy are explicit.
Only the fixed environment and protected /usr/sbin:/usr/bin helper path are
forwarded. Engine temporary state and the package-query RPM database have private
roles. HOME contains only its pinned .rpmmacros database-path setting; hooks stay
empty. Changed tools/configuration, unexpected home/hooks entries,
replaced/copied directories or malformed records refuse startup.
Profile files are cleanup/control metadata, never vault keys or approvals.

A nonblocking OS lease excludes a second supervisor. Every preexisting socket,
file or link at the endpoint refuses; connection failure does not establish a
stale endpoint. A durable random service.active attempt marker is committed
before launch. It is removed only after the exact child is known reaped. Unknown
termination, startup failure or supervisor death retains a restart block even
when the OS lease is released and no socket is observable.

Normal cancellation signals only the supervisor's own child, then uses bounded
kill/reap waits. The creating OS thread stays locked through those waits. Linux
Pdeathsig SIGTERM requests termination of that direct child on creator death; it
does not guarantee termination, kill conmon/container descendants or reconcile
their resources. Unresolved state stays private and retained; no prune, profile
deletion, socket adoption/unlink, forced restart or record reconstruction exists.
Do not remove a marker/socket to force success. An operator must first establish
the exact service/child/resource state; automatic restart/reconciliation is still
unfinished. No project/auth intake is authorized by a ready status.

The hosted synthetic administrator fixture is distinct: it may invoke sudo,
build a public scratch probe image and delete only its newly allocated temporary
profiles after exact process/resource checks. It runs both native Linux
architectures, actual effective isolation and normal/forced-supervisor lifecycle
controls. Exact actual observations, failed development runs, log hashes and
source provenance are in [evidence045](../../harness/evidence/045-controlled-service-hosted.json).
The actual SIGKILL test observed direct-child termination on this Podman version;
the retained attempt marker still blocks restart. It proves no general guarantee
for daemon descendants, containers or interrupted termination. Six-native core
builds and downloaded development-candidate bytes are separately verified in046.

Both initial hosted runs refused their world-writable installed seccomp JSON.
The CI-only preparation helper checks that fixed public policy against its
protected installed-package manifest, then removes group/other write permission
from audited fixed root-owned public ancestors and the package directory, and
sets the fixed policy to0644 without replacing policy bytes. The observed0777
directories become0755. This is a
manifest-consistency check, not a package signature or host
attestation. Product initialization never changes system dependencies or accepts
a writable policy. Exact prerequisite metadata is retained in CI logs.

To reproduce the privileged synthetic checks, use a disposable native Ubuntu24.04
amd64 or arm64 host with Podman4.9.3, crun, cgroup-v2/freezer support, Go1.27.4 on
PATH, Python3 and passwordless sudo for the test administrator. The output paths
must be new; use arm64 on an actual ARM64 host. Supply no project/auth data.

```sh
sudo -n env -i PATH=/usr/sbin:/usr/bin /usr/bin/python3 harness/prepare_podman_ci.py
python3 harness/podman_discovery.py amd64 /tmp/anv-managed-report --managed-service
go build -trimpath -o /tmp/anv-service-lifecycle ./cmd/anv
python3 harness/podman_service_lifecycle.py /tmp/anv-service-lifecycle /tmp/anv-service-lifecycle-report
```

The preparation helper is for this disposable CI administrator fixture only;
ordinary product setup must already meet its trusted dependency prerequisites.
Run the script from the trusted checkout, outside agents. Unknown cleanup retains
the exact fixture. Never remove a retained marker/socket to retry blindly.

Atb28f95a, the internal fixed source-free Libpod resource lifecycle also passes
actual rootful Linux amd64+arm64 tests (review059, actual061, artifacts062).
Creation, ownership refusals, authenticated running/frozen transitions and exact
container/volume removal are verified within that scope. It adds no public
Podman coding session, project/auth input, exec/archive or recovery selector.
Common Work and V2 journal integration, native VM/WSL2 and online/full-product
gates remain mandatory. First626removal failures remain failed in060.
