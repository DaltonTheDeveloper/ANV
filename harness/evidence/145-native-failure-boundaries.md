# 145 preserve native failure boundaries and stop failed fixture work

Goal ACTIVE; full cross-platform v0.1 release BLOCKED/all80 aggregate gates
pending. Same branch and draft PR2. No merge/publication/external posts/force push.

## Actual144 results and retained failures

The a1f4 PR cohort is complete: [33 final jobs](145-144-final-jobs.json) include
22/22 ordinary successes,4/6 finite/recovery successes,2/4 new PTY successes and
the required failing full-product gate. It is not an all-CI/product pass.
Actual checkoutee0483a0ae0a59359a55df0d773848d25343bd9a has the exact full Git
tree ofa1f4b61953d7636ea9ca32598d248622d9d0e429, as established in144.

Both AMD64 finite shards pass8 project cases; both actual fresh-process unspent-
seal cleanup-only recovery shards pass. Both ARM64 project shards ran all4 cases
and all8 failed product exact cleanup with an unknown mutation result. Their
[original ZIPs/API sizes/SHA256/case diagnostics](145-144-finite-failures.json)
are retained. Every shard reached Work past the source-free prelude. The failed
finite rows do not identify which cleanup substage failed; no later absence,
other run or provider receipt is substituted. No mutation retry is authorized.

The144 PTY legacy shards pass; both signed shards fail at different boundaries.
AMD64 reaches both guest sizes, interrupt and subprocess, then loses agent
outcome before terminal ACK/created Go test/DONE. ARM64 completes Go test and
terminal ACK/pause/seal, then has container-remove-begin without its ACK.
[144 original PTY failure ZIPs/prefixes](144-layered-pty-failure.json) remain.
Both restore termios, withhold patches and do not qualify cleanup. The exact
causes remain unknown; the bytes do not prove OOM, IO, timeout or layer causality.

Earlier143's complete4/4 PR PTY cohort/8normalcases and independent offline
captured-data review remain valid bounded historical observations in144. They
cannot erase newer failures or qualify public/full-cancellation/native VM scope.

## Implemented diagnostic correction

Several layers previously replaced lower failures with a generic refusal.
A private closed-stage error now keeps the same rendered operation text and
unwraps only the original caller-selected sentinel. Higher layers copy only
this private label from a cause, never raw provider/transport/guest error text
and never its sentinel into the caller's errors.Is chain. Arbitrary raw errors,
including joined private errors, cannot become printed diagnostic contents.

The TTY attach path distinguishes upgrade/raw entry, initial/changed resize,
input completion, fatal IO, healthy-reader stop, EOF, session and binding checks.
The owner distinguishes joined IO, restoration, native/current gates, terminal
inspection/state/publication and post-ACK checks. The Work wrapper preserves
those closed labels while retaining its original Err classification and zero
result/patch behavior. Cleanup distinguishes DELETE exchange, receipt, current
binding and ACK publication before retirement/absence/volume/final closure.

At terminal-inspection refusal, context status is sampled before g.fail cancels
the owner. Cleanup samples its context at return before its caller stops that
context. Fixed active/deadline/cancelled/unavailable labels describe status at
refusal, not proven causality. Reading after cancellation would be misleading.

No validation predicate/order/short-circuit, request count, resource/IO/resize
budget, header/operation/readiness/cleanup deadline, restoration/join ordering,
cleanup used/begin/no-retry barrier or result withholding rule changes. No extra
provider, filesystem, process or cgroup observation is added. In particular no
OOM evidence is manufactured. These labels diagnose future outcomes; they do
not repair or retrospectively settle the retained failures.

## Stop fixture transactions after the first failed case

The finite driver previously launched its next three cases after an unknown
first transaction, consuming519/532s in the failed ARM shards. It now stops the
parent test after a failed synchronous subtest has completed its defers and
recorded its failed row. The original failed owner/profile remains retained.
All4 cases remain mandatory for success: the unchanged footer requires no test
failure and exactly the expected rows. Recovery and independent native shards
remain unchanged. This reduces only failed-path work, not required acceptance.

## Validation and independent review

Final operative e2ba7d4 Go1.27.4 full race passes (guard63.147s) and vet exits0;
the earlier full race62.443s is retained separately.32 Python controls
pass4.723s. Final targeted closed-label race controls pass1.022s after context
labels. The updated native driver compiles and skips without its dedicated root
fixture; that is not native acceptance. Diffcheck passes. Existing synthetic
transport/terminal controls are regression evidence, not a provider substitute.

[Backend review](145-backend-review.md) verifies check/call/return/defer ordering,
context-label timing and the failed-driver behavior. [Security review](145-security-review.md)
verifies closed origins, unchanged unwrap classes and no new authority.
Exact scoped hashes are recorded; both are independent automated static reviews,
without native execution or certification. The completion contract was updated
before edits. No gate is promoted; new native diagnostics are pending.

## Reproduce and continue the full product

Use the existing disposable native rootful prerequisites and complete PR/manual
workflows; every normal finite/PTY case and actual architecture remains required.
Inspect the closed stage and context-status label before changing behavior.
Retain unknown prefixes/profile/resources. Do not infer receipt/retirement from
API absence or retry an unknown DELETE. The earlier measured fresh-tool hashing
hotspot remains a performance target, without a cache or weakened identity check.

First resolve these normal workflow failures, then complete qualified active
cancellation/public Podman dispatch and mandatory native/VM/WSL2 equivalence,
portable trusted injection, dependency/network policies, limited real Codex/
Claude/generic agents, six final packages/repro/docs and final independent review.
Runner/account choices are deferred by the owner. No full-product ETA is supported.
