# 167: bounded handling of interrupted pidfd measurements

2026-12-03. Existing `feat/anv-v0.1-verification` and draft PR #2. Pulled before
editing; required handoff/report/gate/AGENTS read, mandatory full-platform
contract updated first. Goal ACTIVE; full release BLOCKED/all 80 aggregate gates
pending. No merge/publication/tag/force push or runner/account decision.

## Observed defect and correction

The original owned-process liveness helper treats every failed zero-timeout poll
as a refusal. An owned-self-only Linux reproduction under Go SIGURG delivery
records 291,211 live results and 8,789 EINTR results in 300,000 probes. The process
remains alive; interruption supplies no successful liveness measurement.

The helper now permits at most eight zero-timeout observations on the same
owned fd. A fresh one-entry POLLIN frame is constructed each time. Only literal
`unix.EINTR` with no event data may continue. Any event data refuses, even with an
otherwise inconsistent nil-error/zero-count response or an interruption. Only
nil error, zero count and no events accept. Other errors, inconsistent counts,
negative/non-int32 fds, nil poll and exhausted bounds refuse. Valid owned fd0..2
remain allowed; Docker's separate existing descriptor rules remain unchanged.

This is bounded read-only syscall observation. It adds no sleep/backoff, provider
operation retry, timeout extension, cached success, PID adoption, cleanup or
quiescence authority. The production entry always uses unix.Poll; the private
function parameter is only a deterministic test seam. Existing caller ordering,
ownership, F_GETFD/Signal0/proc/namespace/current and provider checks remain.

A separate standalone run extracts the exact current helper bytes and observes
299,997 live results, 3 helper refusals and 11,593 EINTRs under the same kind of
artificial owned-self signal load. The refusals are preserved. These separate
runs are not a controlled benchmark, a guarantee of no future refusal or proof
that any historical daemon refusal came from EINTR. New native/backend acceptance
is PENDING; no broader provider/cancellation/VM/WSL2/online gate is granted.

## Tests and review

Deterministic controls cover initial success/event/error, interruption followed
by success/event/error, seven interruptions then success on call eight, eight
interruptions refusing, wrapped interruption refusing, event data on interruption,
inconsistent count/events, fresh frames after prior-frame poisoning, invalid-fd
zero-dispatch and nil poll. An actual owned-child test binds its pidfd after
readiness, checks live state, closes only its own input writer, waits for normal
exit/reap and real output EOF, then requires terminal refusal on that original
pidfd. Pipe and pidfd closures are checked; no unrelated process is signaled.

Full local race passes (cmd 2.111s, guard 79.110s, other packages cached), vet
exits 0 and 67 Python tests pass in 12.640s. Independent review found a Low test
oracle gap: the exhaustion expectation reused the production constant, so a
scratch-only 8-to-9 mutation passed. Fixed the expectation to literal eight.
Focused race after this test-only correction passes in 2.061s; production bytes
are unchanged from the full race run. The original finding/mutation evidence is
preserved. The Linux native driver requires both new PASS groups. No CI job,
budget, structural body pin or higher predicate is removed.

[Backend review](167-backend-review.md), [security review](167-security-review.md)
and original source/control/log hashes are retained with this phase. Both final
three-source reviews find no unresolved blocker. Backend focused race passes
in 2.058s and seven isolated mutations are rejected; security controls pass four
groups in 0.010s and preserve the original bound-nine finding and corrected
mutation rejection. Caller/source/pin parity is independently verified. Their
bounded scope does not replace actual source-matched native backend or final review.

## Source166 native preflight component

Parent `e00ef22763ea0b1e3a79cc6c3894aeaccf6df90a` and actual checkout
`c4345d1d3a4decef9209d5ca69402b41e5e7a09d` have the same full Git tree.
Six native CLI/core jobs and assembly pass. Six original small native
report/checksum ZIPs pass official API size/SHA, bounded inventory/EOF and exact
source checks. Each native report verifies three new Go groups and all four
compiled preflight forms: valid inputs, wrong digest, changed plan and restored
positive. Both work-plan proof flags are exact true. Original A/B receipts are
byte-identical, LF and sorted. [Original report receipts](167-166-native-receipts.json).

This is original archive/report inspection. The candidate binaries, full source
chunks and full assembly archive were not reread; no independent native binary
execution, full package verification or current167 probe acceptance is claimed.

## Source166 failures and incomplete CI

At 18:42:48 UTC, the [71-job snapshot](167-166-jobs.json) is 65 success / 4 failure /
2 running. It is not final. Three original failed component ZIPs pass official
API hashes, bounded reads and actual-source checks and remain failed:

* Docker AMD signed-full: empty stdout; initial daemon-state refusal identifies
  the daemon process probe. The combined probe also checks F_GETFD/CLOEXEC and
  signal0. Its historical failed syscall and cause remain unknown.
* Podman ARM recovery: source-free forward second finite exec refuses at the
  terminal publication gate, before the intended recovery work.
* Podman AMD legacy detach: false-owner-detach initial-control AssertionError;
  retained-refusal qualification is false. No cleanup/absence is inferred.

The fourth failure is the mandatory incomplete full-product gate. Original
artifacts and limits are in the [failure index](167-166-failures.json). No whole
cohort, zero-refusal or causal-repair claim follows from other passing jobs.

## Remaining goal and verification

Inspect fresh source-matched probe/provider results without relaxing proofs.
Continue common Docker/Podman native/VM/WSL2 admission and recovery, complete
active/unknown cancellation, explicit network policies and separately limited
real Codex/Claude/generic agents, portable trusted-app injection/migration faults,
full native attack matrix, six final packages/reproduction and final independent
review. Runner/account decisions remain deferred. No defensible full-product ETA;
a Linux component cannot complete this goal.

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The last command must remain exit1 until every mandatory full-product gate has
actual complete evidence. The contract and workflow setup retain native/VM/WSL2
and limited online prerequisites; local self-only controls do not replace them.
