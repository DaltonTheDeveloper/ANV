# Current risks and review provenance

## Completed baseline review

Receiving Codex independently reviewed f454219 and verified fixes through 281986e.
R1 Medium CLI signals skipped cleanup; R2 Low import omitted directory sync. Both
fixes remain intact and real baseline/fixed controls still pass. No critical/high
finding was identified in that baseline boundary. Evidence 013–014 records its
provenance. The same reviewer made the fixes; no human certification is claimed.

## Workspace increment

Current code at 44f6f90 has implementation-author checks and real hosted Linux
acceptance, not a new independent review. The completed baseline review must not
be reused as review of this code. Evidence 015–017 records failures, acceptance
and source-matched candidate artifacts. No critical/high finding is known.

- Source only enters a new random labelled 128 MiB Docker-managed tmpfs volume.
  Exact local-driver options and mount identity are verified; no user-chosen
  host path or disk-volume fallback is exposed. The actual runtime probe verifies
  memory filesystem type/size. No vault/key input exists in this profile.
- Root remains read-only with non-root UID, caps dropped, NNP/seccomp, private
  namespaces, fixed resource limits and network none. Secret-bearing trusted
  execution still accepts zero mounts and separate immutable approved code.
- The entire container is frozen before bounded selected-file archive reads.
  Symlinks/special/extra/oversize paths and invalid text/public refs fail closed;
  no untrusted archive is extracted onto the host. Scratch extras are ignored.
- CLI cancellation and labelled container/memory-volume cleanup pass. Local
  rootless Docker lacks freezing and refuses; no unsupported runtime bypass exists.
- Docker archive APIs could not read container-private tmpfs in the first hosted
  attempt. The managed-memory-volume correction passed actual frozen export;
  the failed attempt is retained, not counted as isolation proof.

## Residual limits

- An unrestricted owner-host agent can read retained originals. File selection is
  owner review, not secret discovery or protection from same-UID hostile processes.
- Owner host, key/authority stream, Docker daemon and reviewed images are trusted.
  Mode checks do not authenticate a human owner or attest image provenance.
- Expiry/cleanup requires a responsive live supervisor and daemon. SIGKILL,
  suspension/crash, host/daemon failure and delayed create responses can orphan
  containers, selected environment or workspace volumes. Manual recovery targets
  an exact verified interrupted transaction; no independent watchdog exists.
- Output suppression does not eliminate side channels; no guaranteed memory
  erasure, swap exclusion, physical power-loss proof or exhaustive recovery.
- Only selected existing text patches and streamed programs are supported. Named
  online agents, live model demonstration, macOS guard, general patches,
  pseudo-TTY/job control, large-model resource profiles and key recovery/rotation
  remain unsupported or unverified. Dependencies must be preinstalled offline.
- Current Linux amd64 candidate core smoke runs natively. Other current targets
  are cross-built; hosted macOS core does not verify macOS guard.
- Known vulnerability scans and review/tests are bounded, not absence-of-flaws proof.

## Gate and history

READY_EXPERIMENTAL covers documented Linux/offline synthetic evaluation only.
Evidence 017 supersedes earlier binaries. Repeated local builds, service ZIP and
internal checksums, cross-host equality and four binary scans pass. No merge or
publication is authorized. The wider host-agent goal is incomplete.

Original access/tool/visibility failures and undiagnosed owner-reported policy
notices remain in the f454219 handoff. Push access and the old independent-review
assignment blocker are resolved. No new reviewer-assignment blocker is invented.
