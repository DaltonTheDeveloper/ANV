# 168: check a selected Podman workspace before project intake

2026-12-03. Existing `feat/anv-v0.1-verification` and draft PR #2. Pulled before
editing; required handoff/report/gate/AGENTS read; mandatory full-platform contract
updated first. Goal ACTIVE; full release BLOCKED/all 80 aggregate gates pending.
No merge/publication/tag/force push or runner/account decision.

## Product change and boundary

`backend-check-changes IMAGE` now has an experimental explicit Podman
profile/runtime-state route. Default Docker behavior is unchanged. The new route
retains the existing native owner-platform gate, exact command grammar and a
two-minute deadline. It accepts no key/input/auth/guest-program option and cannot
be stored as an agent work-plan command. [Usage](../../docs/BACKEND_CHECKS.md).

The guard wrapper invokes the existing finite owner Work API once with a fresh
map containing fixed public `capability.txt`, an absent `optional.txt` candidate
and `/bin/sleep 0`. It requires exit0, exactly the original constant text, empty
stdout/stderr and current context. The expected constant is independent of the
mutable input slice. Original typed errors/transaction retention propagate
unchanged. One fixed CLI status line is checked for write errors, short writes
and cancellation during output. No captured guest output is displayed.

No Work/provider/cleanup primitive, backend fallback, source intake or credential
boundary is relaxed. There is no automatic profile/state setup, image pull,
service restart, operation retry, recovery or new cleanup action. Success covers
this new finite transaction, not old unresolved work, an empty service, future
capability, PTY, full cancellation, native VM/WSL2, online agents or full product.
Status output itself is not atomic authority; errors may follow completed cleanup.

## Actual acceptance wiring and evidence reader

Only the two existing legacy Work jobs (AMD64/ARM64) add the new acceptance. Before
any project/key/vault creation, they use a separate private fixture and runtime
state: refusal without initialization, actual `runtime-init`, then actual selected
capability CLI success. A held-open empty owner stdin writer tests that this flow
can finish without input. Bounded Writer-only captures avoid promoted ReadFrom;
process/output-copier completion requires real EOF. A private fixture outside
t.TempDir is retained on any failure, and the parent report receives partial
commands/state before assertions. No operator cleanup is synthesized.

After success, the native fixture compares exact resource sets, derives the
actual service/image/transaction binding, loads the original complete journal,
requires work/sealed/done/no-pending state, captures its original bytes, and
explicitly checks observer/pipe closure before declaring success or starting
project setup. Product cleanup still comes only from the existing Work API.

The strict reader requires the fixed commands, exact outputs/hashes, all boolean
controls, 35-record chain/order and source-specific binding. Closed record shapes
link container ACK to the native locator, parent/root identities to the binding,
both typed binding copies to the outer identity and distinct exec IDs to the two
finite executions. Unknown/nested auth fields, missing authority fields and
coherently repaired contradictory chains refuse. This is receipt shape/linkage;
the actual native Go loader remains the filesystem/provider authority.

New unit groups are required by native drivers. The receipt tests run explicitly
in ordinary CI. New verifier/control paths are included in evidence freshness;
an AST import-closure regression also catches and closes the older omitted
publication-matrix dependency/control paths. Existing 71 jobs, cases, timeouts
and native/VM/online gates remain. Actual new capability acceptance is PENDING.

## Findings and verification

Independent review found and fixed:

* Low status-write cancellation could return success after a full write. Writer
  error/short-write precedence is preserved, then context cancellation is checked.
* Medium receipt linkage accepted coherent chains with foreign/missing native
  authority, reused execution IDs or unknown fields. Narrow closed association
  checks and repaired-chain negative controls now refuse them.
* Low nested float `2.0` could compare equal to outer integer `2`. Both nested
  bindings now require exact field types and values; float/bool controls refuse.
* Integration omissions left the new validator outside source freshness and its
  tests outside ordinary CI. Both are registered; dependency-closure controls
  additionally detect omitted local verifier imports.
* Low capture-bound test used a WriterTo source and could miss a future promoted
  ReaderFrom bypass. Reader-only sources and an explicit interface assertion now
  test the intended path. Runtime capture was already nonembedded and bounded.

Original findings, initial/intermediate source hashes and before/fixed controls
are retained in [backend review](168-backend-review.md),
[security review](168-security-review.md) and the
[capture-test addendum](168-security-capture-test-addendum.md). No final
independent review substitutes for actual new native capability acceptance.

Full local race passes: final cmd 2.085s, guard cached from its 86.844s fresh run;
vet exits0. After final receipt type corrections, 72 Python tests pass16.264s;
12 completion controls pass1.401s. The final test-only capture oracle correction
passes focused race (cmd1.021s, guard1.058s). Ordinary completion remains exit0;
required-complete remains exit1/all80pending. No native provider is run locally.

## Source167 observations and limits

Parent `49f29530bea4a3575e7bcb5419b982975cf37839` and actual checkout
`fab6ea26bdd763a383dcb7b3e2869ba56808a307` have the same full Git tree.
The [final 71-job snapshot](168-167-final-jobs.json) is 69 success / 2 failure.
Six native CLI/core and assembly, Docker reviewed/PTY, all Podman Work/PTY and
dependency jobs pass. Two original Linux report/checksum ZIPs pass API size/SHA,
bounded inventory/EOF and actual-source checks, including both new pidfd groups
and owned live/terminated-child controls. [Original receipts](168-167-native-receipts.json).
Candidate bytes, full source/assembly archives and the other four native payloads
were not reread; the author did not independently execute native candidates.

The one failed component is ARM publication-phase service readiness, before its
intended fault matrix. Its original ZIP/API/source check is retained in the
[failure index](168-167-failure.json). Cause unknown. Its separate fixture cleanup
observation grants no product cleanup/absence authority. The other failure is the
mandatory incomplete full-product gate. Passing other jobs cannot identify
historical syscall causes, prove zero refusal or qualify the whole backend.

## Remaining work

Inspect actual new capability results, then continue common Docker/Podman
native/VM/WSL2 admission/recovery, full active/unknown cancellation, explicit online
policies and separately limited real Codex/Claude/generic authentication, portable
trusted-app injection/migration faults, complete native attack matrix, six final
packages/reproduction and final independent review. Runner/account choices remain
deferred. No defensible full-product ETA; a Linux subset cannot complete this goal.

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The final command must remain exit1 until all mandatory full-product native,
backend/profile/online/artifact/review gates have complete actual evidence.
