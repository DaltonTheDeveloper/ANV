# 169: concise GitHub progress for external review

2026-12-03. Existing `feat/anv-v0.1-verification` and draft PR #2. Pulled first;
AGENTS/handoff/final report/release gate read; mandatory completion contract
updated before other edits. This increment changes documentation only.

## What changed and why

The top-level progress page still opened with a phase-132 failure. The old audit
repeated historical updates above review advice and included superseded current
claims. Latest details existed elsewhere, but these entry points were misleading.

Replaced `PROGRESS.md`, `docs/control/CURRENT_STATUS.md` and the review brief with
compact, linked descriptions of implemented features, evidence scope, unknown
failures, remaining work, external prerequisites and acceleration priorities.
Original text is preserved byte-for-byte as `PROGRESS_HISTORY_168.md` and
`docs/control/PROGRESS_AUDIT_HISTORY_168.md`, in the same relative directories so
its relative evidence links retain their meaning. Updated handoff/final-report
entry notes and stale current-increment/CI/Podman fields in RELEASE_GATE.json.
Historical verified profiles and original evidence remain.

The review brief explicitly calls out repeated small component/evidence phases,
documentation drift and duplicated proof work as process problems. Prioritize
usable end-to-end integration with early boundary review. No unsupported platform,
agent or package behavior is relabeled as implemented or accepted.

## Observed CI, not final acceptance

Product source remains `093deeed7bcadeb02ad38fb1d80976f6fc228e69` (168).
At 19:57:56 UTC its job APIs exposed 69 jobs: 3 success, 40 running, 26 queued.
Run metadata was sampled earlier than job metadata and may lag; this is not a
complete cohort, artifact replay or new native capability acceptance. Original
API responses are retained in [169-168-ci-observation.json](169-168-ci-observation.json).
Snapshot SHA256: `064bc9cb605a16cf6c7641f956823f0f88d03787e0a7d9a3fd477d6cd2f0ddf4`.
The preceding source's final 69-success/2-failure snapshot remains separately
identified. No run was cancelled, rerun, or reattributed to this documentation.

## Verification actually performed

* `git pull --ff-only origin feat/anv-v0.1-verification`: already up to date.
* `python3 harness/completion.py`: exit 0, `Full product incomplete: 80/80 gates remain`.
* `python3 harness/completion.py --require-complete`: expected exit 1.
* Operative source paths from `harness.completion.SOURCE_PATHS`: no dirty paths;
  digest of HEAD equals product source093deeed:
  `c2545c5488af512129688749b3a5ffa5f15f6eea256e437c2a052d28eb211b05`.
* Local relative links from updated entry documents checked; new evidence and
  original archives exist. History copies equal their original source-168 bytes.
* `git diff --check`: exit 0.

No application/security/build/harness-verifier code changed. No new application
suite or duplicated hosted CI was required for this status repair. The commit
uses `[skip ci]`; this does not waive any applicable product/release check. The
mandatory full-product gate remains BLOCKED, all 80 gates pending. Goal ACTIVE;
no merge, publication, tag, force push, new account or runner decision.

Next engineering targets are in the [review brief](../../docs/control/PROGRESS_AUDIT.md).
Actual source-168 capability results remain pending. Full native desktop VM/WSL2,
cancellation/recovery, online network/auth/real agents, trusted-app/fault matrix,
packages/reproducibility and final review are still required. Runner/account
choices remain deferred by the owner. No defensible full-product ETA is claimed.
