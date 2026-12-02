# 130 early independent bound-slave propagation design review

Baseline `097d7ca5c0197c3d0d7fb52268151a10bdd9a56e`. Read-only preimplementation design review of the proposed new native Docker mount profile. No product edits, namespace mutation, daemon connection, privileged operation, downloaded executable execution or implementation delegation occurred. The two supplied local ZIPs were read as evidence; their digests were computed locally, not re-fetched/authenticated against GitHub by this reviewer.

## Decision

A strictly bound one-way slave profile is compatible with the existing trusted-owner-host/daemon boundary and does not inherently require private-guest setup to prevent agent-to-host mount propagation. This is conditional design acceptance, not verified new support. It must be an explicit closed profile, with actual two-architecture qualification before admission claims; a general allowance for guest propagation tags would be insufficient.

Private and slave mounts do not offer identical protection from the host. A slave may receive host child-mount events while guest tasks are running. Current()/NO_XDEV refusal at capture can withhold export, but cannot undo guest access that already occurred. Document the obligation that the trusted host/daemon does not introduce sensitive mounts or content during the session. This is the same trusted-host/same-UID writer prerequisite already stated in SECURITY/THREAT_MODEL; private guest propagation alone never excluded direct host filesystem writes or held/proc-FD aliases. If the promised policy is isolation from host-originated mount events themselves, private setup is required instead. Do not claim the slave profile supplies that stronger property.

## Actual evidence inspected

Both source-free receipts validate against the current pinned helper, raw hash/size and selected-row links. Both remain capture=false and qualification=false; they are not relabelled as passing capability. Original handles closed, resource sets restored and frozen native brackets are true.

- amd64 ZIP15661113202, SHA256 `24aef8c856ac5ef31860410617bb9968bac7b673ece031959ef8bfd4fc9fb3fc`: guest master191, host shared191, same0:52 tmpfs; original mount IDs remain namespace-local359/159.
- arm64 ZIP15660414432, SHA256 `17d88d55d9cf40e5df95c67f809c213f9e04d4817e8d735ee6f6b31a0287c310`: guest master323, host shared323, same0:54 tmpfs; original IDs431/100.

The observations support the concrete default-layout mismatch, not the proposed propagation/control behavior or new policy admission. Full raw guest metadata may contain kernel-visible paths of the public synthetic image, as declared; no host full-table or credential content was inspected/exported here.

## Required finite profile

1. Admit no guest optional propagation tags for the private branch, or exactly one canonical nonzero master:N for the bound-slave branch. The latter must match the selected original host tmpfs shared:N. Reject guest shared, propagate_from, unbindable, duplicates, unknown/malformed/noncanonical IDs and mismatches. Initially qualify the exact observed host shared:N shape; additional host-tag combinations need explicit supported semantics/evidence rather than incidental acceptance.
2. Capture the original profile kind and full guest/host propagation strings only after the same known-CID/transaction/image/native root/volume proof, before source/tool admission. Revalidate them unchanged at every existing current gate; private↔slave change, changed master/shared group or lost association refuses. A master number alone is not object identity: preserve original held tmpfs/root inode/device and both namespace-local mount IDs, no child mounts, quotas/mode/UID, original process/pidfd/birth/namespaces/cgroup/freezer and fixed daemon bindings. No caller/serialized metadata chooses the association.
3. Keep no new guest capabilities, no-new-privileges, seccomp, nonroot UID, offline network and existing private namespace/cgroup policies. A slave is not a grant of mount privilege. No product mount/chmod/setup repair, helper container, privilege escalation or fallback export is needed. Preserve old commands and separate Podman policy.
4. Keep candidate RESOLVE_BENEATH/NO_SYMLINKS/NO_MAGICLINKS/NO_XDEV and raw-ENOENT/type checks unchanged. Propagated child mounts must cause both native current() and direct candidate traversal to refuse before any usable output. These checks protect the export boundary; they are not a prevention claim for host-originated ingress during a live session. Close handles before cleanup and preserve all failure/no-patch semantics.

## Necessary actual controls before qualification

- On each native architecture, first prove the ordinary bound profile/current/candidate positive on the exact candidate/source/image. Record matching host shared and guest master, original identities and retained propagation across initial/running/final-frozen gates.
- Use a source-free administrator fixture to create only a fresh owned synthetic child tmpfs under its freshly acknowledged volume. Independently show it appears in the exact original guest namespace while frozen, then require a specific current() child-mount refusal and a candidate NO_XDEV crossing refusal with no map/patch. Include an ordinary same-filesystem directory/read positive so the negative is not a broken reader.
- A fixed guest mount syscall against a verified writable directory must return EPERM under unchanged credentials/seccomp/caps. The administrator's successful synthetic tmpfs operation supplies a mechanism positive; do not add sudo, CAP_SYS_ADMIN, a device or a socket to the agent to make this test work. Preserve existing tampering/unshare/namespace controls.
- Remove only the fixture's exact own child mount after closing its temporary child references; verify host/guest child absence and restored original current() before ordinary acknowledged container/volume cleanup. No lazy-detach success claim or unknown mount adoption. Any control failure remains a failed qualification.
- Pure metadata negatives cover wrong master, guest shared/shared+master/propagate_from/unknown/duplicate/zero/noncanonical fields and changed original propagation/IDs. Both actual full stream/PTY create/edit/delete workflows and prior isolation/refusal/cleanup checks remain required. A green source-free mechanism test alone does not qualify coding-agent, VM/WSL2/online/Podman or full product gates.

Exact source and local receipt/hash facts: `/workspace/scratch/anv-130-security-slave-propagation-design.hashes.json`. Full80 completion gates remain pending. No implementation of this new profile was reviewed or tested here.
