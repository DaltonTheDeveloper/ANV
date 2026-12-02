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

Required host measurements: all UID/GID values65534, no supplementary groups or
capabilities, NNP1/seccomp2, namespace identities distinct from the supervisor,
only the loopback interface, read-only root, exact bounded rw/nosuid/nodev tmpfs
at /work with uid/gid65534/mode0700/128MiB, actual cgroup-v2 memory256MiB/1CPU/
64PIDs and expected effective frozen state. The native cgroup leaf must bind the
known immutable container ID. Missing fields, replaced PID/birth, unexpected
kernel layout, mutable mount/namespace/resource state or unsupported kernel APIs
refuse. A selected image cannot supply these observations.

Mountinfo defaults alone do not prove current inode ownership/mode. The check
also validates the exact independently named/labelled volume and live mount,
opens only its pinned host tmpfs root FD through administrator-owned parent
directories, measures current inode metadata and filesystem size/device, and
correlates /work's mount device/root with that FD. It reads no volume contents.
The full existing pre-start inspection/no-host-bind policy is still required.

Initially only the synthetic managed-service fixture invokes this internal
measurement against its exact writer before/after freeze, and against its own
permissive negative control. It is not a public CID/process inspection command
or permission to run Podman Work. Before source intake, the future common Work
adapter must perform strict pre-start metadata validation, these live kernel
measurements and actual freezer transitions, then preserve and recheck that same
process identity before frozen export. Recovery still requires its separate exact
authority and journal protocol.
