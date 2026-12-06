# 130 actual native mount observation and next correction

Source: `097d7ca5c0197c3d0d7fb52268151a10bdd9a56e`.
[Push run46983991380](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46983991380).
Both actual native Linux AMD64/ARM64 observer fixtures pass executed root,
original PID/birth/CID/namespace/held-tmpfs/freeze brackets and exact acknowledged
cleanup/resource-set controls. Both subsequent product capability checks FAIL:

```text
ANV: guard refused: reviewed workspace guest private propagation: original guest mountinfo
```

Both producer reports retain qualification=false and cases=[]. No21-case project
workload runs. The successful observer is metadata-only, not successful Work.
Its cleanup receipt does not independently prove the subsequent failed product
capability's cleanup; that post-failure resource snapshot remains unrecorded.

| Native target | Host work mount | Guest work mount | Device | Host/guest mount IDs |
| --- | --- | --- | --- | --- |
| AMD64 | shared:191 | master:191 |0:52|159 /359|
| ARM64 | shared:323 | master:323 |0:54|100 /431|

Both selected work rows have rw,nosuid,nodev,128MiB,mode700,UID/GID65534.
The exact guest has a sole master tag, with no shared tag. It receives mount
events from the host shared peer group and does not propagate them back. The
current parser requires a private guest with no propagation tag, so it refuses.
The earlier hypothesis is now an actual observed failed predicate.

Original4-member ZIPs retain raw guest tables, root primitive/observation logs,
failed producer reports and image-build logs:

| Target | Artifact | Service ZIP SHA256 |
| --- | --- | --- |
| AMD64 |15661113202|`24aef8c856ac5ef31860410617bb9968bac7b673ece031959ef8bfd4fc9fb3fc`|
| ARM64 |15660414432|`17d88d55d9cf40e5df95c67f809c213f9e04d4817e8d735ee6f6b31a0287c310`|

Files:130-native-{amd64,arm64}.zip and130-native-mount-observation.json.
ZIP/source/driver/primitive-log links, executed fifth test, exact raw byte/hash,
selected row types/membership/IDs/device/transaction/image, original frozen
brackets and cleanup receipts verify locally. No downloaded executable is run.
The full guest raw tables intentionally include kernel-visible public synthetic
image layer paths; no full HOST table, project, environment or file contents are
exported. Temporary provider download links are not published.

## Reviewed next implementation boundary

Early read-only backend/security review supports a narrowly bound one-way slave
branch within the existing trusted-owner-host/daemon boundary. It is distinct
from private mount propagation: host child mounts can reach a slave guest while
the guest is live. Export-time current/NO_XDEV refusal cannot undo an earlier
guest read. The host must not introduce sensitive mounts or content during the
session; unrestricted same-UID host processes remain outside the guard boundary.

The proposed branch accepts private guest propagation or a sole canonical
master:N matching the original host shared:N. Guest shared/propagate_from/other
tags, wrong/changed groups or changed original propagation refuse. Existing
original mount IDs/inodes/namespaces, no-child-mount, UID/caps/seccomp, whole
freeze, direct read/NO_XDEV, owner authority and exact cleanup remain required.
No namespace-mutating helper, new agent privilege, proxy or host bind is proposed.

Actual two-architecture controls must prove host-child mount ingress positively,
then current()/candidate crossing refusal, plus denied guest mount syscalls and
wrong/shared/changed propagation negatives before any qualification. This is
pending implementation/acceptance, not cosmetic normalization or an existing
passing feature. Original failed attempts remain preserved. Broader full-product
and native/VM/WSL2/online/Podman requirements remain BLOCKED/all80 pending.

This evidence/status checkpoint leaves operative source unchanged and uses
[skip ci] so the remaining ordinary097d7ca checks can finish. No merge or release.
