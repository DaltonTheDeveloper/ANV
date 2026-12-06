# Phase165 early bounded independent security review

Baseline `2b3b698710ff4868ad5b2b6776c6855e78f19cb8`; design-only. Reviewed current daemon/session/finite-postgate predicates and the existing sealed diagnostic helpers. No confirmed architecture blocker for an observational closed-label split. Implementation, exact parity and new native fixture remain unreviewed/pending. No cause is inferred for recurring hosted failures.

## Required semantic parity

- Docker daemonCurrent first disjunction is exactly: ctx.Err, prefixes, daemon handle nil, original daemon pidfd live, original socket-creator pidfd live, kernelNamespaceMapping(original daemon PID). Split in that order, one original invocation each, stopping at the first true failure. Do not evaluate namespace/socket/proc predicates early, store success for reuse, add retries/EINTR handling, change poll/signal flags, or relax the mapping. Only a fixed source label changes; retain workRefused/Err identity. Subsequent held socket, namespace/PID/birth/executable/listener/info and end gates remain identical.
- kernelSession.held's nil/closed branch currently returns Err without another close. The next API/data/lifetime/parent/identity/API-current/mapping failures close before returning. The parent-current/data-volume/lifetime-current failures also close. Keep all nil guards, exact short-circuit order and close points; diagnostics must not dereference a failed earlier guard or call a probe again to select its label.
- kernelSession.check initially returns after a failed held call. Its kernelCheck error skips the second held call; either failure closes and withholds the measurement. Preserve this distinction and the final zero result. g.native initially checks session before current; a failed session.check skips the trailing current. Do not make the labels cause unconditional rechecks or a different cleanup path.
- Finite postgate currently checks !terminal before native; false terminal skips the native call. Both retain g.fail once, zero result and existing Err outer class. Rejected-terminal cleanup-only branches and their native/seal/capsule ordering are outside this diagnostic change.

## Error and information boundary

Use the existing podmanStageFailure(oldBaseErr, fixedStage, lowerError) only at sites previously returning oldBaseErr. It copies only the private closed stage, never raw lower Error text or a wrapped lower cause. In particular do not substitute podmanClosedFailure or use the lower context/unknown error as base where old callers returned Err: that would change errors.Is authority classification. Preserve exact Err/context/unknown membership at each original boundary, including original g.fail and self-cancellation. Do not sample context after a cleanup/fail defer to invent a cause.

All new labels must be fixed source strings. No path, PID, namespace value, socket, graph, image, raw API response, argv/output, proc data, original source or secret appears in the rendered label. Lower labels should propagate through the private marker type only. A first-failed predicate records where the existing gate refused, not why an OS/daemon condition changed; timeout/lifetime/mapping labels cannot settle quiescence, absence or cleanup and never permit retries/results.

## Source-free fixture constraints

The proposed root fixture may use only a freshly generated private synthetic graph and its own proc/pidfds; no existing graph ownership/mode changes or daemon adoption. Each six-stage negative must reach its intended first failing branch, not merely match any refusal. A positive composite must pass those six checks and then receive the exact next retained-socket guard refusal. It must stop before probing a real listener/provider. That is branch coverage, not Docker daemon/service authenticity or sandbox admission. All owned files/pidfds/roots are closed before deleting only the fixture's fresh directory; close/cleanup failures fail the fixture.

Add the exact new root test and execution marker to the existing prelude requirements without dropping any old marker, type case, raw observation, UID/native or cleanup checks. The existing anchored Native test selection can include the new test; a zero-test/skip/nonroot log cannot stand for actual root execution. Six ordinary native CLI/core hosts and mocks do not prove this root Linux fixture. Preserve71 jobs and current caps.

## Necessary bounded follow-up controls

Normalize/snapshot exact old and new predicate calls, order, arguments, close points and zero-result paths. Test overlapping failures to prove first-stage short-circuit behavior. For nested diagnostics use synthetic sensitive/raw lower errors plus context cancellation and mutation-unknown sentinels: rendering stays closed, original outer errors.Is membership is unchanged. Existing normal/raw error helpers and unrelated failure paths remain exact baseline bytes. Native branch coverage must retain explicit root/own-process/no-service scope and be freshly executed through the unchanged acceptance path; no current hosted success/causal repair is implied here.

## Actual review activity and limits

Read AGENTS/PLANS/current HANDOFF/FINAL_REPORT/release/contract context; targeted sed/rg reads of daemonCurrent, changesPIDLive/prefixes, kernelSession.held/check, g.native/finite postgate, linuxKernelLifetime, diagnostic helpers and prelude selection. Read-only git HEAD/status/contract diff. No tests, provider/daemon/network/privileged actions, native execution, CI, product edits or delegation. Exact baseline source/context hashes are adjacent. Full80-platform/backend/online completion remains pending and release/publication are false.
