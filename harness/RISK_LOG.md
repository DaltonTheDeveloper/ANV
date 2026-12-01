# Current risks and independent review state

## Completed review and remediated findings

Receiving Codex performed a separate automated implementation review of f454219
and verified fixes through final application source 281986e. No critical/high
finding was identified inside the documented Linux/offline trusted-host model.
The same reviewer made the fixes; there is no second independent review of those
fixes or human certification. Evidence 013 records analysis and reproductions.

- R1 Medium: ordinary CLI signals skipped deferred cleanup and left a synthetic
  selected-secret container beyond signed expiry. Signal-derived context now
  preserves bounded cleanup. Real baseline/fixed controls pass for current code.
- R2 Low: import omitted parent-directory sync. It now uses the existing durable
  create-only helper. Native/hosted real filesystem checks pass; physical
  power-loss recovery is not verified.
- Stale disabled-feature and unconditional expiry design claims were corrected.
- Earlier author parser, cancellation and live expiry fixes remain covered by
  the current hosted acceptance suite. Evidence 001–012 remains historical.

## Residual model and operational limits

- Unrestricted host agents can read retained originals. This is not automatic
  protection for existing host Codex/Claude sessions. Only the containerized
  immutable-image/offline subset is cleared as READY_EXPERIMENTAL.
- Owner host, authority/key stream, daemon and reviewed image remain trusted.
  Same-UID hostile host processes and uncontrolled parent directories are outside
  scope. File modes are not human-owner authentication or immutable storage.
- Timeout/expiry requires a responsive live supervisor and daemon. SIGKILL,
  suspension/crash, host/daemon failure and delayed create responses can orphan
  a running program and selected environment. Recovery is manual and targets a
  verified individual transaction; no independent daemon expiry watchdog exists.
- Trusted code and daemon admins see selected values. No guaranteed Go erasure,
  complete side-channel elimination or image build-provenance attestation.
- Explicit existing text selections only; no interactive editing/source mounts,
  named online integrations, macOS guard or broader patch/recovery operations.
- This review executed the Darwin arm64 candidate natively; other candidate
  targets were cross-built. Hosted Linux source-built CLI isolation is verified.
- Vulnerability scans cover known database entries; review/tests are bounded.

## Gate and provenance

READY_EXPERIMENTAL applies only to the documented subset for synthetic evaluation.
It does not authorize publication/merge or certify production use. Artifact source
281986e, run 46710211429 and evidence 014 supersede earlier binaries. Two local
builds, service ZIP/internal checksums and cross-host binary equality verified.

Earlier workflow/access failures are preserved in the original f454219 handoff.
No additional external review assignment is required to finish this bounded task.
