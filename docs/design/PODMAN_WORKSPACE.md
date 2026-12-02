# Controlled native Linux Podman workspace admission

Implementation plan at baseline03a92ca. This document does not enable a backend
or claim acceptance. Docker V1 trusted execution and default Docker work remain
unchanged. Rootless, desktop VM, WSL2, PTY and online paths remain mandatory work.

The first implementation is the read-only `podman-service-check PRIVATE_PROFILE`
command. It authenticates the actual Unix HTTP request connection and checks
bounded service version/info declarations. At b3b022a, actual native Linux
amd64+arm64 checks pass in050, bounded independent implementation review049 is
complete, and six-native development artifacts verify in051. No runtimeClient,
Work/Trusted or recovery selector uses this transport yet. Native kernel workspace
measurements below remain an admission prerequisite, not an implemented feature.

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

The next internal read-only capability check obtains the known container's live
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

Initially only the synthetic managed-service fixture invokes this internal
measurement against its exact writer before/after freeze, and against its own
permissive negative control. It is not a public CID/process inspection command
or permission to run Podman Work. Before source intake, the future common Work
adapter must perform strict pre-start metadata validation, these live kernel
measurements and actual freezer transitions, then preserve and recheck that same
process identity before frozen export. Recovery still requires its separate exact
authority and journal protocol.
