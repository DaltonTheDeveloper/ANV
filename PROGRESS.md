# ANV current progress

**BLOCKED pending independent security review.** This is not a completed or
published release. Use synthetic credentials only.

Start with [HANDOFF.md](HANDOFF.md) for the full account of what was implemented,
what went wrong, exact evidence and next actions for another Codex.

Implemented and verified within the documented scope:
- MIT foundation, specification/threat model, strict encrypted dotenv import,
  inert public references and names/status-only diagnostics.
- Reviewed selected-text snapshots and safe manual patch export.
- Offline Linux immutable-image guard and owner-signed selected-key trusted run,
  including cancellation cleanup and hard signed expiry.
- Real synthetic Linux controls/negatives, Linux/macOS core CI, known-vulnerability
  checks, four-target reproducible builds/checksums, demo and release documentation.

Current work is on `feat/anv-v0.1-verification` in draft PR #2. The owner merged
PR #1 at an earlier baseline; main alone lacks later hardening.

Remaining: an independent review, remediation of its findings, review-driven
reverification/artifact refresh if needed, and a justified final release-gate
decision. The other Codex can perform that review in a separate workflow.

macOS guard, named online profiles, native execution of every cross-built target,
and broader agent/editing/recovery capabilities remain unverified or unsupported.
See HANDOFF.md and docs/control/FINAL_REPORT.md. No universal protection claim.
