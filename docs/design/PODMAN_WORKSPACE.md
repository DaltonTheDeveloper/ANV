# Controlled native Linux Podman workspace admission

Plan began at baseline03a92ca. Verified internal components below do not enable
a production backend or complete workspace acceptance. Docker V1 trusted execution and default Docker work remain
unchanged. Rootless, desktop VM, WSL2, PTY and online paths remain mandatory work.

The next internal fixed source-free lifecycle is implemented: bounded typed
Libpod image/volume/container calls use the actual authenticated request
connection and exact independent ownership. Local tests, bounded implementation
review059 and actual native Linux amd64+arm64 proof061 pass atb28f95a. Development
artifacts verify in062; failed first626attempts and timing limits remain in060. An unknown create
stays unresolved and blocks cleanup completion/retry, including after an early
absence probe. No project/auth input, public selector or runtimeClient integration
is enabled by this component. The verified historical kernel scope follows.

The first implementation is the read-only `podman-service-check PRIVATE_PROFILE`
command. It authenticates the actual Unix HTTP request connection and checks
bounded service version/info declarations (review049, actual050). At `2d69d6d`,
the internal known-CID host-kernel component below passes actual rootful Linux
amd64+arm64 controls in055, with bounded independent review053 and six-native
development artifacts verified in056. No runtimeClient, Work/Trusted or recovery
selector uses this transport yet. Integration and mutating operations remain
admission prerequisites; the kernel component alone admits no source.

The first Podman workspace path will require an explicit native rootful Linux
operator, a running ANV-controlled service profile and a distinct initialized
private runtime state directory. No automatic sudo, ambient endpoint discovery,
credential inheritance, image pull, project host mount or secret-bearing trusted
execution is admitted. Use a trusted ANV binary outside agents.

The transport retains the independently validated provision, generation,
active-attempt digest, exact owned private socket identity and authenticated
Unix peer PID/birth/executable/argv. A held service lease and unchanged protected
tools/configuration/roles are prerequisites. Every request checks that exact live
identity. Future workspace/background cleanup must retain this transport;
refusal cannot fall back to Docker or
another Podman service. A restarted/replaced service must refuse old recovery.

Image policy uses Podman's own bounded strict JSON schema and immutable native
image ID. Only its canonical PATH default, no image volumes or on-build actions,
and native matching OS/architecture are admitted. Explicit workspace flags clear
image/default/proxy environment and automatic writable tmpfs, fix HOME/TMPDIR,
non-root UID/GID, dropped caps, NNP, read-only root, private namespaces, network
none and existing memory/CPU/PID limits. Only a fresh transaction-labelled bounded
named tmpfs volume is writable. No source or auth enters before strict actual
metadata, native kernel/resource and effective freezer checks pass.

The common Work loop must retain this selected client through input, agent exec,
whole-container freeze, bounded archive validation and exact cleanup. Initially
only selected existing text files are exported; no live copy fallback. Podman's
direct frozen copy passed discovery and will require actual Work acceptance.

The existing private journal gains a separate canonical V2 Podman intent binding
the selected endpoint and full current service identity digest. Existing V1
Docker intents stay Docker-only. Common recovery uses backend-specific presence
and ownership schemas before any removal, checks known immutable IDs, validates
the exact labelled tmpfs/path, and checks the same service again before mutation.
Missing create/volume identity, changed service and corrupt state stay unresolved.
Records remain private and retained; no prune, socket adoption or broad deletion.
Paused orphan removal retains the documented possible brief resume of existing
isolated processes. Recovery starts no new coding session and exports no patch.

Before advertising this path, require isolated protocol/path/refusal tests,
independent early and final implementation review, real native Linux amd64+arm64
edit/test/patch/subprocess/original-retention and attack/cleanup controls, exact
service-change/foreign-resource/active-lease recovery refusals, and preserved
Docker/native regressions. All80 full-product gates remain pending until their
complete required scopes pass; this increment cannot substitute for VM/online
or final package/review proof.

## Trusted native kernel measurement contract

The implemented internal read-only capability check obtains the known container's live
PID from the authenticated service, pins its PID/birth with a pidfd and an open
native proc directory, and compares the same daemon PID/state before and after
measurement. The observer and service must first share PID/mount/user/cgroup
namespaces and native root identity, and proc's own PID must match the observer's
native PID. Unknown mappings or chroots refuse. It reads only kernel status, namespace identities, mountinfo,
network-interface and cgroup metadata; no process environment, memory, project
file or container-root traversal is used. Proc and cgroup roots must have the
actual Linux kernel filesystem types. All reads and parsers are bounded.

Required host measurements: all UID/GID values65534, no additional group authority or
capabilities, NNP1/seccomp2, namespace identities distinct from the supervisor,
only the loopback interface, read-only root, exact bounded rw/nosuid/nodev tmpfs
at /work with uid/gid65534/mode0700/128MiB, actual cgroup-v2 memory256MiB/1CPU/
64PIDs and expected effective frozen state. The native cgroup leaf must bind the
known immutable container ID. Missing fields, replaced PID/birth, unexpected
kernel layout, mutable mount/namespace/resource state or unsupported kernel APIs
refuse. A selected image cannot supply these observations.

The cgroup2 mount root must map the full native hierarchy; a bind of a subtree
refuses. The exact live PID must be listed in that domain cgroup before/after,
and cgroup.freeze request state must agree with cgroup.events completion and the
authenticated API state. Resource values describe upper bounds on charged memory,
CPU bandwidth and PIDs; ancestor constraints may be tighter. memory.max is not a
combined RAM+swap or secure-erasure claim. Existing network positive/negative and
exec/subprocess controls remain necessary; only-lo and init status alone do not
complete their attack assertions. Sequential running reads are preflight snapshots,
not an atomic/continuous attestation. Future intake/export must include the actual
frozen-state measurement while retaining the same PID/service/volume identity.

Mountinfo defaults alone do not prove current inode ownership/mode. The check
also validates the exact independently named/labelled volume and live mount,
opens only its pinned host tmpfs root FD through protected profile/graph ancestors,
measures current inode metadata and filesystem size/device, and
correlates /work's mount device/root with that FD. It reads no volume contents.
The full existing pre-start inspection/no-host-bind policy is still required.

The profile and graph remain root-private, and graph/volumes remains root-owned
and nonwritable by other users. Podman4.9.3 creates the exact named0700 volume
parent as configured UID/GID65534; its identity/metadata are checked through a
pinned directory handle. That host parent is not mounted or passed to an agent;
the containing root-private ancestors prevent host traversal. Only _data is the
named tmpfs mount. Measurement never chowns/repairs engine metadata, and rechecks
the named volume/path/mount binding after the kernel reads.

The complete mount table rejects unknown/duplicate mountpoints and /work
descendants. Its conservative incidental schema separately permits typed kernel
proc/sys/cgroup mounts, bounded standard /dev tmpfs/devpts/mqueue/shm, fixed OCI
masked paths and read-only engine system files on the approved vfs backing
filesystem. Those incidental kernel mounts have their own write semantics; /work
is the only writable selected-source mount, not literally the only writable
kernel mount. Mountinfo does not authenticate a host filename; exact pre-start
API/no-host-bind and controlled service/runtime policy remain independent.
Unrecognized native layout refuses until actual observations qualify a reviewed
schema; it cannot silently broaden this allowlist.

Only the synthetic managed-service fixture invokes this internal measurement.
At `2d69d6d`, actual Linux amd64+arm64 runs pass four running/frozen snapshots with
eight checks each and the same process identity. Its actual permissive control,
changed observer mount namespace and changed tmpfs mode refuse; cleanup and
service lifecycle pass. Evidence055 retains exact scope and earlier failed runs.
It is not a public CID/process inspection command
or permission to run Podman Work. Before source intake, the future common Work
adapter must perform strict pre-start metadata validation, these live kernel
measurements and actual freezer transitions, then preserve and recheck that same
process identity before frozen export. Recovery still requires its separate exact
authority and journal protocol.


## Next implementation sequence (planned, unsupported)

Replace only runtimeClient's internal operation result with an IO/Run/Output
abstraction so Docker can retain its existing exec adapter and Podman can use
direct HTTP on the same authenticated connection for each request. Preserve
agent exit status, cancellation and selected-client background cleanup. A
separate peer preflight followed by a Podman CLI connection is insufficient.
Docker V1 secret approvals must never be reinterpreted as Podman authority.

Typed resource lifecycle is verified in061. Next implement bounded authenticated
exec/archive operations; expose no arbitrary URL or public process probe.
Validate the independently supplied native image ID and exact generated resource
identity. Exec must authenticate its upgraded connection and bound stream frames,
handle stdin half-close and cancellation, and never close borrowed user stdin.
PTY remains separately pending. No host process, socket or endpoint fallback.

Integrate full pre-start metadata with actual running/frozen/unfrozen checks
before intake and same-identity frozen checks before bounded archive export.
Retain one selected service/client and exact image/CID/volume/transaction through
every phase. Workspaces accept no project secret or vault/key. Initially preserve
the existing reviewed-text limitation until broader patches are implemented.

Add a canonical V2 Podman journal binding backend, protected profile, provision
and generation, active attempt, peer PID/birth and socket identity. Preserve
Docker V1 intent semantics. Recovery first handles a workspace supervisor crash
with the same responsive controlled service. Before removal, require exact
backend-specific presence/ownership and known immutable resource identity;
unknown create/volume identity, replaced service or corrupt state stays unresolved.
No prune, automatic unknown-service adoption or blind marker/socket removal.
Service/VM loss needs its own explicit verified reconciliation protocol.

Require early and final bounded independent review, real native Linux amd64+arm64
edit/test/applicable-patch/subprocess/original-retention plus tampering, active
lease, interruption and exact recovery controls; preserve six-native/core/Docker
regressions. Then continue equivalent VM/WSL2, portable trusted application,
PTY/full-text/dependency/network/limited-auth/real-agent and final package gates.
These steps are implementation guidance, not evidence that the paths exist.

Read early review063 before implementing exec/archive: same authenticated upgraded
connection, actual pinned-service headers/detach behavior, buffered first-frame
retention, bound terminal exec identity/status, finite/pollable owned IO and
complete frozen archive framing/parent-path rules are explicit prerequisites.
Synthetic descriptor/footer/header probes are recorded separately; they add no
source intake, streaming, PTY, VM or recovery support.
