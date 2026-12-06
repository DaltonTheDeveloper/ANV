# 138 integrated Podman Work: implementation in progress

Status captured 2026-12-03 01:31 UTC, before implementation commit/native CI.
Branch `feat/anv-v0.1-verification`, draft PR #2. Full release BLOCKED; goal
ACTIVE. No merge, publication, force push or reduced completion contract.

The working tree now contains an integrated private finite Podman coding flow:
reviewed source seeding, real edit/test execution, frozen create/edit/delete
collection, product-owned exact teardown and fresh-process cleanup-only recovery
from an unspent seal. It reuses the existing API, native custody, journal and
owner Stage patch validation. Separate legacy/signed synthetic owner cases and
AMD64/ARM64 native CI are being wired together. This is uncommitted implementation,
not actual runtime qualification or public CLI admission.

Completed local race checks recorded in the workspace: preflight 2.632s,
journal/budget controls 21.024s, native driver compilation/skip 18.542s and
recovery compilation/skip 17.898s. Privileged acceptance skips here: this workspace
is UID1000 without the required rootful native fixture. No mock/skip is counted
as backend success. Read-only backend/security implementation reviews requested.

Next checkpoint: fix review findings, commit the whole normal-work/teardown/
recovery increment, run the real two-architecture jobs and preserve exact failures
or passes. Interactive input/PTY, active-cancellation cleanup and public Podman
admission remain unfinished. Missing platform/VM/WSL2, trusted injection,
dependency/network/limited online-agent, package and final review gates remain
mandatory; all80 aggregate full-product cells remain pending.

Last verified source remains e04b1c8, with all22 ordinary jobs passing and the
11-artifact component proof in137. New source changes invalidate affected current
candidate claims until rerun. Prior unexplained Podman/ARM failures are preserved.
The owner-reported usage-policy notices have no available diagnostic; their cause
is unknown and they are not the current implementation blocker.

For a reviewing ChatGPT/Codex: read docs/control/PROGRESS_AUDIT.md, the integration
plan and upcoming implementation diff. Check cleanup grants, joined IO, genuine
ACKs, data-handle closure, no retry after a deletion boundary, actual test coverage
and whether work directly advances a usable workflow. Avoid another isolated
model milestone or duplicated evidence verifier. No reliable full-product ETA is
available while major integrations and native/online acceptance remain.
