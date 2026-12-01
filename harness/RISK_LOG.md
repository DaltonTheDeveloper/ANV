# Current risks and review state

## Open release gate

Independent security review has not been assigned or performed. Author review,
known-vulnerability scans and passing tests are recorded; none is independent
signoff. The goal is paused BLOCKED. See HANDOFF.md for the receiving Codex's
review scope and exact next steps. Review may find additional implementation gaps.

## Remediated author findings

- Medium interrupted-create cleanup gap: known random transaction names/labels
  support bounded cleanup when no ID is returned. Real cancellation test passes.
- Medium approval-expiry gap: signed expiry now bounds execution, not only initial
  validation. A real before/after regression fails on old code and passes on fix.
- Invalid bytes in comment lines are rejected. Root public .anv staging accepts
  only canonical inert references, while other hidden paths remain unsupported.
- CI is pinned to Go 1.27.4; pinned govulncheck passes known-vulnerability checks.

Evidence 007, 010, 011 and 012 records commands/results and limitations. Earlier
HIGH labels included high-priority unfinished implementation work; do not treat
those old labels as reproduced unresolved findings in the final candidate.
Independent review must assess the current code and assign its own severities.

## Residual model and operational limits

- Owner host, signing authority, daemon and reviewed image are trusted. An agent
  with unrestricted same-UID host tools bypasses the guarded-agent boundary.
- Staging/export handles only explicit existing text selections. Guard runs code
  baked into images; no turnkey named online agent/editing workflow is verified.
- No guaranteed Go memory erasure, universal side-channel prevention, image build
  provenance proof, or exhaustive crash/daemon-loss recovery proof.
- A daemon loss/host crash can require manual orphan inspection. Recovery/rotation
  and broader patch operations remain unsupported.
- macOS guard, named online profiles and every native architecture are unverified.
- Historical pre-expiry-fix binaries are not current. Current provenance/checksums
  are in evidence/012-expiry-candidate.json and 012-expiry-artifacts.sha256.

## Resolved workflow issues

Initial local-only commits reduced visibility. GitHub's later HTTP 403 push
block was resolved by owner connector access changes. PR #1 was merged at an
older baseline; all later work is in PR #2. Some summary notes lagged successful
checks; the handoff refreshes them. Tool syntax failures delayed work but were
not counted as successful tests. Client-visible policy notices were not diagnosed.

The previous Cloud workspace's /usr/bin/go was not the Go compiler. The verified
compiler was /workspace/scratch/toolchain/go/bin/go; do not assume that path exists
in another environment. Go 1.25 is the API minimum; the candidate compiler is 1.27.4.
