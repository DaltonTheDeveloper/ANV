# 166: check saved coding-work inputs before starting a sandbox

2026-12-03. Existing `feat/anv-v0.1-verification`, draft PR #2. Pulled before
editing; read AGENTS/handoff/final report/release gate and updated the mandatory
cross-platform contract first. Goal ACTIVE; full release BLOCKED, all 80 aggregate
gates pending. No merge/publication/tag/force push or runner/account decision.

## Product behavior and boundary

`work-plan-check OWNER_PLAN EXPECTED_DIGEST` verifies the canonical public saved
intent against its separately retained SHA256. It then samples the same initial
signer/snapshot/change-plan/unused-output-path preflight used by execution, and
stops at the existing private adapter boundary. A fresh per-call sentinel can
only qualify through exact identity equality. The built-in callback returns no
files or status and cannot reach a provider or patch publication. Derived and
original contexts are checked at the appropriate boundaries; short or failed
status output is an error.

The command prints one fixed status line. It does not consume owner stdin or
interpret/open the saved runtime/profile selectors. It performs no explicit
vault/key operation, runtime initialization, guest execution, engine/image or
terminal/native-capability check. Other owner inputs are still read in their
selected roles; arbitrary aliases are not a guarantee against naming some other
owner file. No reservation, atomic currentness, cached approval, cleanup,
recovery or backend authority is created. Every actual run repeats all initial
and final checks. Guard sources and `runWorkChangesUsing` remain exact parent
bytes. [Usage and sample](../../docs/WORK_PLANS.md).

This is useful preparation for the coding workflow, not an additional admitted
platform or online profile. Missing runtime/profile paths can pass the check.
The saved plan remains reusable public intent; neither the plan nor the separate
digest may be supplied by the untrusted agent as replacement owner approval.

## Verification

Local full race passes: cmd 1.830s; unchanged guard/other packages cached. Vet
exits 0. All 67 Python tests pass in 12.096s. The 11 completion-integrity tests
pass in 1.217s after metadata updates. Ordinary completion exits 0 and required
complete exits 1, preserving all 80 missing full-product gates.

Three new Go groups exercise four finite/PTY signed/legacy forms and three
selector combinations, no stdin/execution dispatch, opaque unopened selectors,
saved-intent retention, repeated checks, changed current authority after success,
existing/missing patch paths, wrong digest/cancellation/outer options, and output
error/short-write refusal. Existing save/run groups remain. A locally compiled CLI
also passes six actual legacy finite/PTY selector scenarios with wrong digest,
changed plan, existing patch and restored positives. [Local compiled observations](166-local-compiled-preflight.json).
That smoke is Linux-only, from recorded uncommitted source hashes; it executes no
provider and cannot qualify six-native signed forms or packaged bytes.

Native drivers now require the three new Go PASS groups and four actual compiled
form check/wrong-digest/changed-plan/restored-positive cases. Both primary
assembly and supplemental inspection require the new exact-true preflight flag;
missing/false/integer flag controls refuse. No CI job or budget was removed.
Actual new six-native compiled acceptance is PENDING.

[Independent backend review](166-backend-review.md) and
[security review](166-security-review.md), early reports and exact source/control
hashes are retained alongside this report. Their scope is application/preflight
and proof enforcement, not backend/native/online execution or full-product approval.

Both final reviews find no confirmed unresolved defect. Backend race controls
pass 9 groups in 1.450s and synthetic assembly controls pass in 1.867s. Security
controls pass 10 groups in 0.254s and primary proof controls pass in 1.787s.
Independent sentinel/weak-success mutations are detected, including a legal
all-deleted PTY regression that could otherwise reach patch publication in a
scratch-only mutated copy. Opaque FIFO/dangling selectors and boundary
cancellation controls pass. A reviewer fixture cleanup correction and the
guide-only targets wording correction are preserved with their original records.
All eight code and two guide hashes match both final manifests.

## Source165 component acceptance and failures

Parent `1da1ec1d7c2290ca5080001fd4013ab17b6ea49d` and actual checkout
`6c0fc0e41203d2252efcfdce0eb38aa3b0eee3dd` have the same full Git tree.
Six native CLI/core jobs and assembly have passing CI statuses, as do Docker
reviewed workspaces, PTY, publication, backend discovery and dependency jobs.
Two original Linux supplement payloads pass official API byte/size/SHA and strict
index/report/binary checks. The other four native payloads, full canonical source
chunks and full assembly archive were not reread here. No all-six artifact,
independent native execution or cross-host repetition claim follows.
[Two-native result index](166-165-linux-native-results.json).

Both original dependency ZIPs replay all eight signed/legacy Linux AMD64/ARM64
saved-plan install/cache-miss cases: actual CLI-byte binding, canonical plan and
run argv, driver/fixture/image/tool/source checks, the exact six-marker source-free
root prelude, bracketed network controls, complete channels and manual Git patch
replay. This verifies the new source165 root-control execution in that component.
It does not diagnose earlier failures or qualify the new166 preflight command.
Native resource/retention observations remain source-bound fixture observations.
[Original archives and proof](166-165-dependency-results.json).

Four original Podman failure archives pass API/bounded-inventory/actual-source
checks and remain failed: ARM finite-cancel and ARM signed-PTY service readiness;
ARM signed-finite source-free forward second exec created/start publication gate;
ARM recovery's local-publication fault allocation/native-start prerequisite.
These are before the intended work cases. Causes remain unknown. A fixture's
own cleanup observation does not grant product cleanup/absence or intended-case
authority. [Original failure index](166-165-failure-results.json).

Parent-source readers are frozen from their exact Git blobs when replaying these
archives. They do not waive the new current-source preflight proof requirement.
No retries erase failures. The [final CI snapshot](166-165-jobs.json) at 18:19:28 UTC is 66 success /
5 failure across all 71 original jobs. Four Podman failures and the mandatory
incomplete full-product gate remain failed; no whole-cohort pass is inferred.

## Next work and reproducible limits

Follow recorded Podman stages without relaxing predicates. Continue common
Docker/Podman native/VM/WSL2 admission and recovery, full active/unknown
cancellation, explicit network policies and separately limited real
Codex/Claude/generic authentication, portable trusted-app/migration faults,
full native attack matrix, six final packages/reproduction and final independent
review. Runner/account choices remain deferred by the owner. There is no
defensible full-product ETA; a Linux component cannot complete this goal.

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The last command must still exit 1. See the mandatory contract's exact per-gate
prerequisites and native workflow setup; actual native/WSL2/VM capability and
limited online accounts cannot be replaced by local mocks or cross-builds.
