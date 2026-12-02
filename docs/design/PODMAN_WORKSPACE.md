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
