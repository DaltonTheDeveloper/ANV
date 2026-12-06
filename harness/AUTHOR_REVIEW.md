# Historical author review (not independent review)

This record predates the receiving Codex review in [evidence 013](evidence/013-independent-review.md).
Its pending-review statements describe the earlier checkpoint.

Reviewed against harness/roles/REVIEW.md on 2026-12-01. This is a record of
implementation-author analysis, not a second reviewer or security certification.

| Boundary | Outcome / evidence |
| --- | --- |
| dotenv parsing | literal-only narrow grammar, bounded input, generic errors, invalid UTF-8/NUL/CR rejected, adversarial/fuzz tests |
| vault | random-key AES-GCM with authenticated version header, create-only private files, ownership/mode checks, no final symlink following, originals retained |
| public output | names/status only; exact inert .anv accepted by staging, no production value-print path or blacklist filter |
| staging/patch | explicit selections, bounded regular text, no links/traversal, retained manifest digest, baseline hashes, actual patch application test |
| Docker inputs | fixed client endpoint/config/env, immutable image ID, rejected image env/volumes, no host mounts, fixed runtime restrictions inspected before start |
| actual isolation | real host/env/root/network controls, kernel namespace comparison and cancellation cleanup; no mock claimed as proof |
| approval | owner key remains outside agent, canonical domain-separated signature, expiry/nonce, all public policy fields bound, one-use receipt |
| trusted run | exact selected names, no source mounts, fixed signed argv/image/label/network, values via stdin, output discarded, cleanup errors fail |

Remediated during implementation:
- Medium: signed expiry was checked before preparation but did not bound running
  execution. A hard runtime deadline and real before/after regression were added.
- Medium: interrupted create could lose its cleanup ID. Known random transaction
  names and checked labels permit cleanup; actual running cancellation test added.
- Low: comments bypassed invalid UTF-8/NUL/CR checks. Whole-line checks added.
- Low: hidden-path blanket restriction excluded legitimate public .anv. A narrow
  canonical-reference exception now refuses literal values in creation/export.
- Durability concern: consumed approval files now sync their owner directory.

Residual limits: trusted owner host/daemon/image; unrestricted host agents and
same-UID host adversaries excluded; no guaranteed Go memory erasure; container
environment visible to trusted daemon administrators; power-loss or disconnected
daemon may need manual orphan inspection; manifest labels are not build provenance;
output suppression does not remove side channels; unverified macOS guard/online
profiles. These limits are documented rather than reported as verified defenses.

No independent reviewer has assessed these conclusions. Reviewer must reproduce
supported acceptance, evaluate remaining attack paths, assign severity and record
signoff or required remediation. Release gate stays BLOCKED until that review.
