# Controlled Podman service provisioning

This increment provisions an explicit rootful Linux Podman4.9.3 service. It is
separate from workspace admission: production Work/Trusted still select Docker,
and full product/backend/VM/online gates remain BLOCKED. Local parser/filesystem
tests are not daemon or kernel proof. Hosted actual provisioning/lifecycle and
effective-control discovery plus final implementation review are pending.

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
controls. Those results and their source hashes will be recorded separately.

Both initial hosted runs refused their world-writable installed seccomp JSON.
The CI-only preparation helper checks that fixed public policy against its
protected installed-package manifest, then hardens the fixed root-owned package
directory to0755 and policy to0644 without replacing policy bytes. This is a
manifest-consistency check, not a package signature or host
attestation. Product initialization never changes system dependencies or accepts
a writable policy. Exact prerequisite metadata is retained in CI logs.
