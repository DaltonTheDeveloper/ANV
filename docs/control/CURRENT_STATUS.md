# ANV current progress for review

Updated2026-12-03. Same `feat/anv-v0.1-verification` branch and draft PR #2.

## Current163: offline dependency workflow; Windows transport repair pending

Added a runnable local npm dependency-install workflow inside the existing
private offline coding workspace: ordinary package install/use, subprocess and
reviewed edit/create/delete patch. Explicit private cache/config; lifecycle-hook
positive/suppression and offline cache-miss controls. No Go/runtime/secret-boundary
change. Two native Docker AMD64/ARM64 jobs add8 signed/legacy sessions, preserving
all69 old jobs (71 total). Actual new acceptance remains pending; no online,
Podman/VM/WSL2 or full-product qualification follows.

Read [163 implementation/review/evidence](../../harness/evidence/163-offline-dependency-workflow.md) and [runnable example](../../examples/dependencies/README.md).
Local process/evidence controls and host npm protocol smoke pass; host smoke is
not ANV admission or the actual Node22 image. Independent reviews fix exact-child
teardown/setup, strict deadline and read-before-inventory gaps. Fresh full local
results and exact review hashes are recorded with the checkpoint.

At e0203e4, four actual Linux/macOS small report/binary bundles and all4 canonical
source chunks pass official API bytes/SHA, exact checkout/tree, bounded payload
and full source-vs-Git verification. Both Windows core/CLI steps and original full
uploads PASS, but supplementary checksum checks FAIL and assembly is SKIPPED.
The new reader expectedLF while native Windows Python writesCRLF. Fixed exact
Windows LF-or-CRLF tables with A/B raw equality/all membership/hashes preserved;
18target/ending controls pass. Actual Windows refresh remains pending. Original
oversized Windows bundles were not read; no all-six/whole-cohort pass.
[Source162 artifact inspection](../../harness/evidence/163-162-native-results.json). Final source162 CI is64success/4failure/1skipped: two Windows supplement
failures, an AMD signed-detach source-free lifecycle failure and the mandatory
full-product gate; assembly is skipped. No whole-cohort pass.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Next: all-six Windows/assembly refresh, actual dependency workflow acceptance,
network policies/separately limited real agents, common Docker/Podman desktopVM/
WSL2 and full cancellation/recovery, trusted-app/migration faults, complete native
attack matrix and final six packages/reproduction/review. Runner/account choices
remain deferred. Same branch/draft PR #2; no merge/publication authorized.
No defensible full-product ETA yet. Avoid duplicate CI/repeated old proof;
prioritize usable product work and diagnose failures without relaxing guards.

For another ChatGPT/Codex: read this status, linked evidence, [handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json) and [mandatory contract](../../harness/COMPLETION_CONTRACT.json). Separate implemented features, exact-source component evidence and missing full-product qualification.
