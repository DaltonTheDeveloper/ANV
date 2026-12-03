# ANV current progress for review

Updated 2026-12-03. Existing `feat/anv-v0.1-verification`, draft PR #2.

## Current 167: bounded pidfd interruption handling

Fixed a reproduced availability defect in the shared Linux pidfd liveness probe.
A signal-interrupted zero-timeout poll may be re-observed on the same owned fd,
up to eight calls. Only literal EINTR with no event data can continue. Events,
other errors, inconsistent results, invalid descriptors and exhaustion refuse.
Every sample uses a fresh frame. Higher ownership/proc/namespace/Signal0/provider
checks and operation/cleanup authority are unchanged. Actual new native backend
acceptance remains pending. [Implementation and evidence](../../harness/evidence/167-pidfd-signal-interruptions.md).

Owned-self-only signal stress reproduced 8,789 interrupted polls in 300,000 old
probes. A separate exact-helper run recorded 299,997 live results, 3 refusals and
11,593 interruptions. These artificial runs demonstrate a mechanism, not a
controlled benchmark, zero-refusal guarantee or cause of a historical daemon
failure. Deterministic bounds/event/error/fresh-frame tests and an actual owned
live/terminated-child pidfd control pass. Full race/vet and 67 Python tests pass;
after a review-found oracle correction, focused race passes in 2.061s. The test
now pins eight independently of the implementation constant. Both final independent
reviews find no unresolved blocker; original finding/control hashes are retained.

Source e00ef22's six original native report/checksum ZIPs verify all four compiled
preflight forms, wrong-digest/changed-plan/refreshed positives, three new Go groups
and exact proof flags on Windows/macOS/Linux AMD64+ARM64. All six native jobs and
assembly pass. Candidate binaries, full source and assembly archives were not
reread or independently executed in this inspection. [Original receipts](../../harness/evidence/167-166-native-receipts.json).

The parent CI snapshot is not final: 65 success / 4 failure / 2 running at
18:42:48 UTC across 71 jobs. Three original failed component archives are kept:
Docker signed-full daemon process probe; Podman ARM source-free forward terminal
publication gate; Podman AMD false-owner-detach initial-control assertion. Causes
remain unknown; intended work and cleanup/absence cannot be inferred. The fourth
failure is the required incomplete full-product gate. [Failure evidence](../../harness/evidence/167-166-failures.json).

Goal ACTIVE; full cross-platform release BLOCKED, all 80 aggregate gates pending.
Next: actual source-matched probe/backend observations and remaining common
Docker/Podman native/VM/WSL2 admission/recovery, full cancellation, explicit online
policies and limited real agents, trusted-app/migration faults, attack matrix,
six final packages/reproduction and final review. Runner/account choices stay
deferred. Same branch/draft PR #2; no merge or publication. No full-product ETA.

For another ChatGPT/Codex: read the linked evidence, [handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json) and [mandatory contract](../../harness/COMPLETION_CONTRACT.json). Keep implementation, exact-source component results and full-product requirements distinct.
