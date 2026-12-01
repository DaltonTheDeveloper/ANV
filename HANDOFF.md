# ANV handoff for the next Codex

Status: **BLOCKED pending independent security review**, not a failed build.
This document is the current overview; chronological evidence remains in harness/evidence.
The implementation author wrote this handoff. It is not independent signoff.

## Start with the correct branch

- Repository: https://github.com/DaltonTheDeveloper/ANV
- Current work: `feat/anv-v0.1-verification`, draft PR #2:
  https://github.com/DaltonTheDeveloper/ANV/pull/2
- PR #1 was merged into main at the earlier a45cd5d baseline. Main does not yet
  contain the later cancellation, expiry, staging and verification hardening.
- Latest production-code/artifact source: f523cce5654880f88b6f44b9e6ed5bd64a24803f.
  Subsequent commits before this handoff changed documentation/state only.
- Pre-handoff branch HEAD: edcabf8685cf53008d3a976c0a73eea5efd018cd.
  Review the current PR head, not just that historical SHA.
- Preserve existing edits. Fetch and use the verification branch or a fresh
  checkout; do not reset main or overwrite another agent's work.

Read AGENTS.md, START_HERE.md, PLANS.md, docs/design/*, docs/ACCEPTANCE.md,
RELEASE_GATE.json, harness/roles/REVIEW.md and harness/AUTHOR_REVIEW.md.

## What was implemented

| Area | Current implementation | Important limit |
| --- | --- | --- |
| Project foundation | MIT license, spec, threat model, phase plan, tickets, evidence/risk log | Started from README only; requested planning files did not exist initially |
| Import/storage | Strict literal dotenv parser; create-only AES-256-GCM owner-private vault; input retained | Owner supplies a random 32-byte key through stdin; not a password/KDF or OS keychain |
| Public surface | Inert NAME=anv://NAME references, names-only list, status-only doctor | No secret-value print command, proxy or runtime agent resolver |
| Staging/export | Explicit selected text files, hash-bound reviewed snapshot, manual patch export; canonical root .anv exception | Existing UTF-8 text files only; no added/deleted/binary files, links, traversal or other hidden paths |
| Linux guard | Immutable local image ID, fixed argv, fresh empty Docker client config, fixed endpoint/env, no host mounts, non-root, no capabilities, read-only root, NNP, private namespaces, offline network | Runs code baked into reviewed images; no live source-editing mount or turnkey named-agent setup |
| Owner approval | Private Ed25519 authority outside the agent; signature binds image, argv, selected names, manifest, offline policy, expiry and nonce | Owner host/signing authority remain trusted; unrestricted host agents are outside the model |
| Trusted run | Selected values via Docker-client stdin, no source mount, suppressed program output, single-use approval, hard signed execution deadline | Docker admins can see container env; suppression does not remove timing/exit-status side channels |
| Release work | Synthetic demo, user/security docs, CI, four-target builds, checksums, Homebrew template, unpublished launch draft | No public release, package, tag or external announcement was published |

All tests used synthetic values. Originals are never automatically deleted by
production ANV commands. No claim of universal credential protection is made.

## What actually passed

- `make verify`: Go race tests, vet and CLI build.
- `make verify-isolation`: real local rootless Linux Docker and hosted Linux
  containers, not mocked Docker output. Positive controls show probes can read
  supplied synthetic host/env data, write root and reach a synthetic server.
- Guarded negatives: host marker/env absence, denied root write, non-root UID,
  zero capabilities, no-new-privileges, no tested sockets/host paths, offline TCP.
- Actual kernel PID/mount/network/UTS/IPC/cgroup namespace comparisons.
- Trusted selected-only values, stdout/stderr suppression, replay refusal,
  missing/tampered approval and wrong-manifest refusal, cancellation and expiry.
- Real expiry regression: the new test fails against the prior implementation
  and passes after the fix; it observes a running process and verifies removal.
- Hosted Linux and macOS core checks. **This does not verify macOS guard.**
- Pinned Go 1.27.4 and govulncheck v1.10.0; known-vulnerability scans passed.
  Database checks are not an audit or proof against unknown flaws.
- Two local builds of Linux/macOS amd64/arm64 artifacts were byte-identical.
  All four also matched the downloaded CI binaries. ZIP/internal checksums verified.
- Native Linux artifact import/list/doctor/public-reference staging smoke passed.
  Other local targets were cross-built; native ARM execution is not claimed.

Useful exact evidence:

| Item | Location |
| --- | --- |
| Full report | docs/control/FINAL_REPORT.md |
| Current artifact checksums | harness/evidence/012-expiry-artifacts.sha256 |
| Cross-host comparison and provenance | harness/evidence/012-expiry-candidate.json |
| Expiry failing-before/passing-after control | harness/evidence/011-expiry-and-repro.md |
| Supported acceptance matrix | docs/ACCEPTANCE.md |
| Author review, explicitly not independent | harness/AUTHOR_REVIEW.md |
| Post-fix verification run | https://github.com/DaltonTheDeveloper/ANV/actions/runs/46597405266 |
| Latest pre-handoff branch CI, passed | https://github.com/DaltonTheDeveloper/ANV/actions/runs/46598855374 |

The current post-fix CI artifact is ID 15462695829. Its PR head was f523cce;
GitHub checked out merge commit 113458ac49359fba1d883863dc6f95a38e147aec.
Application sources were compared and matched. Source archives/commit metadata
correctly differ. Earlier evidence 008/009 and older binaries are historical,
not the final post-expiry-fix candidate.

Local paths in the previous Cloud environment (may not exist in a new workspace):
- Repository: /workspace/ANV
- Verified compiler: /workspace/scratch/toolchain/go/bin/go
- Current local artifacts: /workspace/ANV/dist/expiry-candidate-a
Use the recorded CI artifact/source and compiler if those files are unavailable.

## Why work paused, and what went wrong in the workflow

The final blocker was **reviewer assignment**, not missing Docker, GitHub access,
compilation failure or a currently failing supported acceptance test.

The author treated independent review as an unmet release gate. No separate
reviewer was assigned or run. The session did not permit starting additional
review agents without explicit delegation, so the author asked which review
route to use. With that choice unanswered, the goal was paused after three idle
continuations. The author should have arranged the review route earlier rather
than letting this become a late workflow stall. CI, scans, author analysis and
merging PR #1 were not represented as independent signoff.

A separate Codex can perform the fresh review if its workflow supports it. There
is no inherent requirement to hire an external consultant or obtain a human
certification. Describe an automated review as automated, and record its source
revision, method, findings and limits; do not invent a reviewer or signoff.

Earlier resolved problems also contributed to confusion:

- Commits were initially kept local too long, so the user could not see progress.
- Git push then returned HTTP 403 because connector repository access was missing.
  The owner updated access; permissions were rechecked and pushes now work.
- Repeated malformed tool/orchestration calls caused avoidable delays. They were
  corrected; failed calls were not counted as successful implementation/tests.
  The reason for client-visible usage-policy notices was not established. Do not
  infer that they were caused by ANV or that they are security test results.
- PR #1 was merged while implementation continued. Later work was put in PR #2;
  a review of main alone would miss the hardening.
- Some summary/ticket notes remained stale after later successful tests. This
  handoff refreshes them; use exact evidence/revisions over old pending labels.

## Actual technical findings fixed

- Interrupted container creation could lose the returned container ID before
  cleanup. Known random transaction names/labels now support bounded cleanup.
- Signed expiry was validated before preparation but did not bound execution.
  The trusted runtime now has a hard deadline, with a real regression control.
- Parser comment lines bypassed some invalid-byte checks; checks now apply to
  complete lines.
- A blanket hidden-path staging rule excluded legitimate public .anv. A narrow
  canonical-reference-only exception was added, with negative tests.
- CI compiler selection was aligned with the verified candidate compiler rather
  than the minimum module language version.

Historical HIGH labels in early risk/ticket notes included implementation
priorities/gaps. They are not evidence of a reproduced, still-unfixed high-severity
vulnerability in the final candidate. Independent review may discover new issues;
no claim that none exist is made.

## What remains in the goal

1. Independently review current PR #2, including whether the restrictive
   image-only/text-only workflow satisfies the intended v0.1 scope. Do not treat
   the synthetic harness as verified Codex/Claude online integration.
2. Write a review report with revision, method, severity, reproduction and limits.
   Check parser/storage/path races, Docker config/image hazards, authority and
   signature provenance, secret delivery, lifecycle/cancellation/expiry and claims.
3. Fix every confirmed critical/high finding; add meaningful regression evidence
   and rerun affected checks. Rebuild/compare artifacts if application code changes.
4. Reconcile final report, risk log, tickets and RELEASE_GATE.json. Classify
   READY_EXPERIMENTAL only if the review and supported evidence justify it.
   Otherwise retain BLOCKED/FAILED with exact reasons; no rubber-stamp signoff.
5. Commit/push the result and update PR #2. Merging or release publication still
   requires the appropriate owner authorization; no force push or external posts.

The following are **not completed/verified** and must remain explicit limits:
- macOS guard and named Codex/Claude online profiles.
- Native execution of every cross-built architecture.
- General interactive agent/source-editing integration, binary/add/delete patch export.
- Key rotation/recovery, exhaustive power-loss/daemon-disconnect fault injection,
  secure memory erasure, removal of all side channels, or build-provenance attestation.

These are not silently promised as complete features. If the intended release
scope requires them, they are additional implementation/testing work. Otherwise
retain their experimental/unsupported status in the Linux/offline v0.1 claims.

## Reproduce and finish

Use a fresh or clean verification checkout, Go 1.27.4, Linux Docker with builtin
seccomp, Bash, Python 3 and the system patch utility. macOS core checks are
separate from Linux-only isolation. No real credentials are needed or permitted.

```sh
make verify GO=/absolute/path/to/go1.27.4/bin/go
make verify-isolation GO=/absolute/path/to/go1.27.4/bin/go
GO=/absolute/path/to/go1.27.4/bin/go bash scripts/demo.sh
```

From a clean checkout, build twice into NEW directories (the script refuses
existing outputs):

```sh
GO=/absolute/path/to/go1.27.4/bin/go bash scripts/build-release.sh dist/review-a
GO=/absolute/path/to/go1.27.4/bin/go bash scripts/build-release.sh dist/review-b
cmp dist/review-a/SHA256SUMS dist/review-b/SHA256SUMS
(cd dist/review-a && sha256sum -c SHA256SUMS)
```

Review actual evidence and limitations, not just green jobs. Do not rerun the
whole unchanged suite merely to look busy. Record new evidence when changes,
failures or unresolved concerns warrant it. No release gate was cleared by
writing this handoff, and the paused goal was not automatically resumed.
