# 152 terminal-hangup test ordering repair and native outcomes

Goal active; full cross-platform MIT v0.1 release BLOCKED, all80 aggregate gates
pending. Same branch/draft PR2, no merge or publication. Pulled before editing;
the mandatory completion contract was updated first.

## Reproduced problem and correction

Source151 native Linux AMD64 failed the new local owned-terminal hangup primitive:
protected stderr reached EOF before JOINED_UNAVAILABLE. Its parent did not collect
child status before failing, so that hosted log alone does not show why the child
exited. The original [native command record](152-151-native-linux-amd64-failure.json)
is retained. This failure blocks six-target candidate assembly.

Locally, the same test reproduced failures. Adding parent Wait diagnostics gave
10 failures in1000 repetitions, each exit1 (not a signal-death observation).
Temporary protected pre-finish TCGETS diagnostics gave2 failures in500 repetitions:
TCGETS still succeeded and terminal.finish returned success. Input refusal can
precede completion of kernel master-close hangup. The old test assumed input
refusal already meant restoration was impossible; its own assertion then failed
on the unavailable stdout channel. Original/local diagnostic logs are retained.
These local observations expose the ordering defect; they do not retroactively
supply the missing hosted child's status or diagnose unrelated backend failures.

The corrected primitive requires exact EIO on its still-owned original input
descriptor before calling finish. A successful TCGETS is only a read-only pending
observation. An unexpected error or expired existing1second context refuses before
EIO is accepted. No terminal mutation or descriptor replacement occurs in this
wait. Restoration must still fail, the protected joined marker and real stderr
EOF/process success remain mandatory, and the parent's original slave must still
report native EIO. No unavailable terminal becomes a restored/EOF/transcript claim.
Unexpected marker failures now collect the original child status for diagnosis.
Production runtime, CLI, provider, journal, authority and cleanup bytes are unchanged.

Final non-race1000 repetitions pass8.744s. Full race passes (guard88.633s) before
the final deadline-order correction; final affected race5 repetitions pass6.298s.
Full and final affected vet exit0. No Python implementation changed. The prior
32 Python controls remain historical; no new Python run is attributed here.
[Backend review](152-backend-review.md) and [security review](152-security-review.md)
cover the final one-file source/hash. Both caught the deadline-check ordering
detail, fixed before final checks. No remaining confirmed finding in that scope;
no reviewer provider/native-backend run. Revised hosted native-core proof is pending.

## Actual151 hangup results and retained prerequisite refusal

All4 actual native Podman signed/legacy AMD64/ARM64 hangup cases pass their separate
retained-refusal gate. Each records restored=false, terminal_eof=false, incomplete
captured prefix, genuine protected stderr/process join without force, CLI exit1,
no patch, unchanged native-bound pending journal/resources after checker exit and
exact ineligible cleanup-only recovery refusal. The complete no-result-text flag
is absent; only the captured prefix is checked. No explicit process signal is sent
by the fixture; kernel HUP remains possible. Later guest snapshots grant no ACK,
quiescence, continuing-state guarantee or cleanup authority. Normal qualification,
exact cleanup, public/full-cancel/full-product remain false.

A separate ARM64 signed-authority job fails in the older authenticated source-free
lifecycle prerequisite before its intended Work case: retained session guard
refused because the observed native kernel process exited. Its precise cause is
unknown; no retry or administrative substitution qualifies the intended case.
19/20PTY jobs pass, including all4 hangup jobs. Publication4/4 passes;
finite/recovery3/6 passes with3 still running at the [recorded snapshot](152-151-jobs-snapshot.json).
There is no complete successful151 cohort, candidate assembly or full-product claim.

[Five original ZIPs/API size/SHA/source and bounded observations](152-151-selected-results.json)
retain all4 hangup results and that prerequisite failure. Actual PR checkout
6eb1ea1170544a08d67feadf1ef9e591a6dfbb91 and source head214b6ab have identical
full Git treea8f1ff52c70bbfc45349985506d16577fca0f1e7 (fetched and compared).
This is implementation-author bounded original-data inspection, not independent
native replay or final packaged-byte proof. No downloaded executable ran.
Earlier150 publication allocation refusal and149/148 failures stay separately
retained; passing151 publication-exec does not diagnose their causes.

## Reproduce and next work

Local reproduction/check: `go test -count=1000 -timeout=120s ./internal/guard
-run '^TestPodmanOwnedTerminalNative$/^hangup$'`; final race uses `-race -count=5`.
Run all six native-core jobs on the revised source and preserve any failure.
Actual hangup uses the existing disposable rootful prerequisites and full
`.github/workflows/podman-pty.yml`, with pty-legacy-hangup/pty-signed-hangup shards.
The retained private profile/service/state are not ANV cleanup or durable storage;
external runner disposal remains external.

Continue complete usable coding workflows, qualified full cancellation/recovery
and public Podman admission. Negative retention alone does not complete them.
Native Docker/Podman VM and WSL2 equivalence, portable trusted-app injection,
dependency/network policies, separately limited real Codex/Claude/generic auth,
six final packages/installers/repro/docs and full-product review remain mandatory.
Runner/account decisions remain deferred; no full-product ETA is supported.
