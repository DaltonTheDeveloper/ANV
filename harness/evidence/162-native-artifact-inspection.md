# 162: bounded native evidence inspection; full release blocked

2026-12-03. Same `feat/anv-v0.1-verification` and draft PR #2. Pulled before
edits, read HANDOFF/FINAL_REPORT/RELEASE_GATE/AGENTS, updated the mandatory
cross-platform contract first. Goal ACTIVE; all80 full-product gates pending.
No merge, release, publication, tag, force push or runner/account choice.

## What changed and why

Prior native bundles exceeded the32MiB artifact reader limit. Added supplementary
report/one-binary bundles plus indexed16MiB full-source chunks, preserving all
Git source and original full native uploads. The original full candidate assembler,
six native jobs, all69 CI jobs and existing time bounds remain. Original full
upload precedes supplementary preparation; the old download glob excludes the
new artifact names. No Go/runtime/agent/secret boundary change or dependency.

The producer compares actual CLI/A/B binary bytes and both original checksum
tables before emitting one copy. The offline checker pins official external
API ZIP digests, exact target/commit, closed inventories and report/component/
driver hashes. Complete ordered source chunks reconstruct the Linux/amd64 gzip
and verify every Git blob/mode against the explicit commit. Six-target agreement
uses raw TAR, allowing different gzip headers. Other targets' raw-TAR hashes
are producer declarations here; the unchanged primary assembler independently
checks all six full archives. The offline one-copy bundle cannot independently
repeat the original three-binary comparison. No candidate is executed/extracted.

Strengthened existing source verification: canonical commit object rather than
HEAD; compressed/expanded/member read bounds; sparse/special/PAX refusal before
directory handling; exact TAR end framing. All original Git membership/blob/mode/
metadata checks remain. The function-local `re` import preserves the historical
AST-loaded caller's fixed namespace. See [runnable instructions](../../docs/NATIVE_ARTIFACT_INSPECTION.md).

## Review and local checks

Early and final bounded backend/security reviews cover eight changed sources.
Fixed reproduced gaps: missing external API digest for source-part wrappers;
unknown directory PAX acceptance; unbounded ZIP-member read request despite a
declared-size bound; and omitted source-test fingerprint freshness. The ZIP
control uses a regression variant, not an invented historical-source snapshot.
Explicit member read budget is now declared size+1 followed by EOF; all part
descriptors require official API SHA256. Source tests now affect the completion
fingerprint. No confirmed unresolved finding remains in the recorded scope.

Full local Python suite:58 tests/9.081s PASS. After the final literal freshness
path addition, completion unit suite11/1.265s PASS and ordinary checker exits0.
Tests include real six-target Git/ZIP positives, real17MiB/two-part source,
different gzip headers with equal raw TAR, coherently relinked mutations,
duplicate/link/traversal/scope/target/source refusals, historical commit after
HEAD advances, tree-OID refusal, optimized-mode refusal, and read/decompression/
TAR framing limits. Synthetic opaque candidate bytes are never executed.
No Go changes: prior161 race/vet result is historical, not a new162 execution.
New full hosted CI and actual supplementary upload/readability remain pending.

[Backend review](162-backend-review.md), [security review](162-security-review.md),
[hashed original controls/logs](162-review-artifacts.json).

## Source161 native result and failures

Exact source `0100041be5d9eb40dcc8cea5e0330ffba7edcf3c` finishes69 jobs:
64success/5failure. Actual checkout `391c2883bf6b22cee63335aa646d1f29884422cc`
shares full Git tree `38a6c56e560a3caf9af5a9baebc893cc93f63542` with that source.
All four new signed/legacy Linux AMD64/ARM64 rejected-result PTY shards pass:
12 independent cases configured125/130/255, real input/resize/interrupt/
subprocess/completion markers, original terminal restore, dual EOF, exact
cleanup/no-result refusal and unchanged strict protected receipt replay.
Configured numeric codes are inputs, not independent numeric guest-status
receipts or actual signal termination tests. Live guest bytes were already shown.

All eight original positive/failure ZIPs are retained, bounded and checked
against official API bytes/SHA, exact source/tree and original log hashes.
The author's archive replay is not independent native execution or packaged
candidate-byte proof. Six core jobs and assembly pass by job status only;
their oversized original bundles were not inspected by this checkpoint.

| Failing component | Actual observation | Limit |
| --- | --- | --- |
| ARM publication phase | controlled service readiness unavailable | before intended case |
| ARM legacy PTY cancellation | controlled service readiness unavailable | before intended case |
| AMD signed PTY | source-free journaled-forward command124 refusal: `provider finite execution: finite exec final native session` |82.21s, before intended PTY work |
| AMD finite legacy | initial unpause guard refusal |42.19s, before seed/agent |

The fifth failure is the mandatory incomplete full-product gate. Causes remain
unknown. No retry, timeout increase, resource absence/cleanup, causal repair or
whole-cohort pass is inferred. Terminal cleanup cannot authorize earlier refusals.
[Original archive/result index](162-161-native-results.json),
[final69-job snapshot](162-161-final-jobs.json).

## Next work and review priorities

Read actual new six-native supplementary bundles and complete source chunks;
keep transport success distinct from native/product acceptance. Diagnose the
four original prerequisite failures from their recorded stages without relaxing
custody/terminal/cleanup gates or retrying them to erase evidence. Then continue
the usable coding workflow: common Docker/Podman/VM/WSL2 admission and recovery,
full active cancellation/unknown recovery, dependency installation/network
policies, separate limited real Codex/Claude/generic authentication, portable
trusted-app injection and migration rebind/faults, complete native attack matrix,
six final packages/reproduction and final independent review.

To speed work: avoid duplicate CI and repeatedly replaying unchanged historical
proof. Use the small artifacts to inspect current source evidence. Keep product
implementation ahead of further receipt-only expansion. The full goal cannot
be completed by Linux components. Runner/account decisions remain deferred by
the owner. No reliable full-product completion date is supported yet.

```sh
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
git diff --check
```

The required-complete command must exit1 while full native/backend/online gates
are pending. Actual runners and dedicated limited accounts require the platform
prerequisites recorded per gate; cross-builds/mocks do not satisfy those gates.
