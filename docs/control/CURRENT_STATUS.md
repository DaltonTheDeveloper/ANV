# ANV current status

Updated 2026-12-03, phase171. Existing `feat/anv-v0.1-verification`, draft PR #2.

## Current 171: prepare and check an owner-private native binary bundle

Added keyless `app-stage` and `app-check`: one selected private native executable,
new private read-only copy/manifest, target/dependency checks and retained digest.
Originals stay unchanged; partial/failed outputs remain for inspection. Neither
command approves or executes code, reads an unlock key or delivers credentials.
[Usage](../../docs/NATIVE_APPLICATIONS.md).

Local full race passes (cmd3.115s, nativeapp4.281s; unchanged guard cached), vet0
and all72 Python tests pass. Bounded review found and fixed Go's stubbed PE DLL
listing and unchecked manifest attributes; exact23-source/final-prose hashes,
original reproductions, fix replays and mutation controls are retained. A reviewed
Windows fixture/recipe follow-up explicitly sets the copied input owner SID. Six
native candidate jobs now require actual CLI copy/check, packaged-byte equality,
tamper/refusal/restored positives and source retention. Fresh acceptance pending.
[Implementation/evidence](../../harness/evidence/171-keyless-native-bundle.md).

Prior productfd98cc8 CI is FINAL:70success1failure/all71jobs; only mandatory
incomplete-product gate fails. Two original AMD64/ARM64 legacy Work ZIPs verify
the new source-free capability's35-record receipts at exact source/full Git tree.
Other candidate/full-source/assembly archives were not reread. No historical
causal repair, current171 native qualification or full-backend claim follows.
[Native capability proof](../../harness/evidence/171-170-capability-results.json).

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Native application approval/execution/credentials remain unsupported; complete
code-loading closure and atomic Windows job containment are still prerequisites.
Common native/desktop VM/WSL2 backend/recovery, full cancellation, explicit online
policies/limited real agents, faults, final packages/repro and final review remain.
Runner/account choices deferred. Same branch/draft PR #2; no merge/publication.

For review, read [PROGRESS](../../PROGRESS.md), the compact
[review brief](PROGRESS_AUDIT.md), [release gate](../../RELEASE_GATE.json) and
[mandatory contract](../../harness/COMPLETION_CONTRACT.json).
