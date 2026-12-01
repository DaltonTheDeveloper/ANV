# ANV v0.1 experimental candidate report

Classification: **BLOCKED — independent security review/signoff pending**.
Implementation, real supported-path acceptance and reproducible artifacts are
reviewable in follow-up draft PR #2:
https://github.com/DaltonTheDeveloper/ANV/pull/2
Earlier baseline PR #1 was merged; later hardening is in PR #2. No public
release, tag, Homebrew package or external announcement has been published.

## Implemented behavior

Strict literal dotenv import preserves originals and creates an AES-256-GCM
owner-private vault. Public .anv references are inert; list and doctor emit only
names/status. Explicit text selections become digest-bound reviewed snapshots;
patch export verifies the baseline and creates a file for manual review/apply.
Root .anv staging accepts only exact canonical inert references.

Linux Docker guard uses reviewed immutable image IDs and fixed argv, no host
mounts or inherited project environment, non-root UID, dropped capabilities,
read-only root, no-new-privileges, private namespaces and offline network.
Owner-signed canonical plans bind image, argv, selected key names, manifest,
network, expiry and nonce. Trusted execution has no agent-writable source mount,
suppresses program output, consumes approval once and stops at signed expiry.
Values travel to the trusted Docker client through stdin, never CLI arguments
or a temporary env file. Docker administrators remain trusted.

## Verification and remediated findings

Local make verify and make verify-isolation pass using Go 1.27.4. All data is
synthetic. Real Linux positive controls and negatives cover host files/env,
writable root, privileges, kernel namespace separation, reachable local server
versus denied guarded network, selected-only values, output suppression, signed
policy/refusal cases, replay, cancellation cleanup and hard execution expiry.

Author review found and remediated a medium expiry issue: validation before
preparation did not itself bound execution duration. The new real expiry test
fails against the previous code and passes after the deadline fix, confirming
both a running positive control and removal of container metadata. A prior
interrupted-create cleanup gap was also remediated. See evidence 007 and 011.
No independent review or certification is claimed.

Hosted run 46597405266 passed Linux/macOS core checks, pinned vulnerability scans,
real Linux isolation (including expiry) and artifacts for head f523cce:
https://github.com/DaltonTheDeveloper/ANV/actions/runs/46597405266
Go's govulncheck v1.10.0 also passed local source analysis and binary analysis of
all four post-fix targets. This checks known entries, not unknown/design flaws.

## Reproducible artifacts

Current local artifact source: f523cce5654880f88b6f44b9e6ed5bd64a24803f.
Compiler: go1.27.4 linux/amd64. Two clean local builds produced byte-identical
Linux/macOS amd64/arm64 binaries and source archives. Checksums verified.
Native Linux candidate import/list/doctor and public-reference staging smoke
passed. Other local targets were cross-built, not run locally.

The downloaded CI ZIP (artifact 15462695829) verified against its service digest
and internal checksums. All four CI binaries match the local binaries byte for
byte. CI checked out PR merge commit 113458ac49359fba1d883863dc6f95a38e147aec;
application source matches f523cce. Archive/commit metadata correctly differ.
Evidence: harness/evidence/012-expiry-candidate.json and
harness/evidence/012-expiry-artifacts.sha256.
Local files: /workspace/ANV/dist/expiry-candidate-a.
Earlier artifacts/evidence remain historical and predate the expiry correction.

## Limits and remaining gate

The owner host, signing authority and Docker daemon are outside the guarded
agent and trusted. An unrestricted same-UID host agent defeats this model.
Owners must review the entire image and exact plan. Manifest labels associate
reviewed inputs; they are not build-provenance proof. Suppression does not remove
timing/exit-status side channels. Go does not guarantee complete memory erasure.
Host crashes/daemon loss may require manual orphan inspection. Recovery/rotation,
binary patch export and online network policies are unsupported.

macOS core CI passed; macOS guard, ARM native execution and named online profiles
remain unverified. Homebrew is a placeholder template and launch copy is a draft.
Use synthetic credentials while blocked. An independent reviewer must reproduce
the matrix using harness/roles/REVIEW.md, record findings and signoff or required
remediation. Author analysis is explicitly separate in harness/AUTHOR_REVIEW.md.
The goal is paused BLOCKED pending reviewer assignment after three continuation
turns without review progress. Resume by selecting a separate review agent in
the conversation or providing an independent reviewer. The reviewer should use
harness/roles/REVIEW.md and docs/release/REVIEW.md, run the supported matrix,
record findings, and require remediation of any critical/high findings. No
independent signoff has been fabricated.

## Cross-Codex continuation

The current overview, resolved workflow failures and actionable remaining goal
are consolidated in [HANDOFF.md](../../HANDOFF.md). The receiving Codex can
perform a separate review; an external human certification is not inherently
required. This documentation update does not constitute independent signoff or
clear the existing gate. As checked for this handoff, PR #2 has no reviews and
pre-handoff HEAD edcabf8 passed hosted workflow 46598855374.
