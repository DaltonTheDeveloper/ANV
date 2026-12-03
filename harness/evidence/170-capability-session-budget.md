# 170: share the reviewed Work owner-session budget

2026-12-03. Same `feat/anv-v0.1-verification`, draft PR #2. Pulled before edits;
AGENTS/handoff/final report/release gate read. The mandatory cross-platform
completion contract was updated first. Full product BLOCKED/all 80 aggregate
gates pending; goal ACTIVE. No merge, publication or runner/account decision.

## Observed failure and evidence limits

The first source-168 AMD64 legacy Work job failed its newly added source-free
capability positive. Uninitialized-state negative and `runtime-init` passed;
the subsequent actual capability CLI returned exit 1. The whole Go test ran
120.20 seconds, no project case began, and the fixture retained its runtime state.
The original failure is [indexed here](170-168-capability-failure.json), with the
[original ZIP](170-168-podman-amd64-legacy.zip). Its API digest/size, closed bounded
inventory, real EOF, log hash/size, native Linux x86_64 report, partial command
receipt, and actual checkout/source full Git tree equality were checked.

Product source: `093deeed7bcadeb02ad38fb1d80976f6fc228e69`.
Actual PR checkout: `a65ff7a637fea9e1aee4cd315d622b57fcd50db5`.
Equal full Git tree: `944201eaf0acf610d2f64dc3113c6702ce9be217`.
Run `47189988344`, job `144552501536`, artifact `15767088306`.
Original ZIP: 167796 bytes, SHA256
`0c0fb4bd537e18df80db4312d7241b3a12fb63ca2a52396da31f8f18b981b7c2`.

The capability CLI had a separate two-minute ceiling although it invokes the
same complete Work pipeline whose ordinary CLI allows thirty minutes. The
separate source-free forward prelude took 108.08 seconds on that runner; source-
free lifecycle took 47.49 seconds. These are different workloads, not a controlled
benchmark. The 120.20-second whole-test failure is compatible with the shorter
ceiling, but its generic retained refusal does not prove the exact failing stage
or causal repair. No cleanup, absence, project-case or capability acceptance is
inferred from that failure. No rerun/retry/adoption of its retained transaction
was attempted.

## Product change and boundary

Added one shared `reviewedWorkSessionLimit = 30 * time.Minute` for the normal
reviewed Work CLI and the fixed-input Podman capability command. Normal Work's
existing budget is unchanged; the capability check now uses that same ceiling.
An earlier parent deadline or cancellation still wins, and the child context is
cancelled on return. No owner-selectable duration or arbitrary program is added.

This lengthens only the capability command's owner-session budget. A stalled
check may remain active longer while its owner is alive. Resource limits,
per-operation/exchange/cleanup bounds, unknown mutation retention, native guard
checks, fixed public inputs, exact result checks and typed refusals are unchanged.
The native fixture's fifteen-minute context and every CI job timeout are
unchanged. No daemon restart, backend fallback, retry, broader cleanup/recovery,
input/key/auth read, host mount/socket or new platform authority follows.

The [usage guide](../../docs/BACKEND_CHECKS.md) explains the shared ceiling and
retention limits. Unsupported VM/WSL2/online paths remain unsupported. Original
source-168 failure remains failed; fresh actual native capability acceptance is
required before any new qualification claim.

## Verification actually performed

* Focused race: capability dispatch/outcome and reviewed Work authority flow,
  PASS, cmd 1.307s.
* `go test -race ./...` using Go 1.27.4: PASS, cmd 1.925s, guard 79.541s;
  other packages cached.
* `go vet ./...`: exit 0.
* `python3 -m unittest discover -s harness -p test_completion.py`: 12 tests PASS,
  1.930s. No Python verifier behavior changed.
* Ordinary completion validation: exit 0, all 80 aggregate gates incomplete.
  `--require-complete`: expected exit 1.
* `git diff --check`: exit 0. Updated entry links and original failure archive
  provenance checked. No guard/provider/native fixture/workflow source changed.

Deadline tests pin the literal thirty-minute interval independently of the
production constant. They cover exact earlier-parent deadline inheritance, a
longer-lived parent remaining bounded, child cancellation on return, and existing
one-call/typed-refusal/cancelled-output/short-write/write-error behavior. The
ordinary reviewed Work dispatch test also independently pins its prior budget.
These deterministic callback tests verify scheduling/dispatch, not a real backend.

Bounded independent [backend review](170-backend-review.md) found no further
defect in the five-path candidate. Its [manifest](170-backend-review.hashes.json)
and [original controls](170-backend-review-controls.zip) are retained: isolated
race PASS 1.444s; three mutations (two-minute ceiling, lost parent context,
uncancelled child) were detected. Reviewed source hashes and eight unchanged
reference hashes were checked. This does not provide native isolation
certification. The separate [source-only security review](170-security-review.md)
also found no concrete unresolved concern; it ran no tests/provider operations or
historical replay. Its [five-source hashes](170-security-review.hashes.json) agree
exactly with the author/backend hashes. Its verdict arrived after the product
commit was pushed and is recorded in this documentation closeout; operative
source is unchanged. Fresh hosted qualification remains pending.

## Remaining full-product work

Common Docker/Podman native and desktop VM/WSL2 admission/setup/recovery, full
active/unknown cancellation, explicit online network enforcement and separate
limited real Codex/Claude/generic agents, portable trusted-app injection and native
faults, full attack matrix, six final binaries/installers/packages/reproducibility
and final independent review remain required. Runner/account choices stay deferred
by the owner. No Linux subset completion or defensible full-product ETA is claimed.

Nine original workflows started for product `fd98cc89b3af1d0d51a2b7c63a4c505561e30eb0`.
[Run-status snapshot](170-fresh-ci.json); no native acceptance follows yet.
The documentation closeout leaves operative source unchanged and skips duplicate
CI. No workflow was cancelled or rerun.
