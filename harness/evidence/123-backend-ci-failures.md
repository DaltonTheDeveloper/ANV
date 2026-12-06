# 123 bounded backend CI failure diagnosis

Three failures remain failures. This read-only review fetched GitHub logs/metadata and the three failed ZIPs, verified their digests and parsed inert diagnostics. No retries, provider calls, downloaded executable execution, guard changes or broad matrix reruns.

## Source and exact boundaries

Push executes 332e4010bcc5fc7702c6f8d3bfa873b2968d16b3. Both PR artifacts execute merge 76e3f2341196c12fdb589104970fe810a6054d4b; GitHub's merge tree and local pushed tree both equal `ae95dec8980748b395193a1b3d5e2f364a965c08`. The relevant provider/operations/API/live-publication/fixture/driver sources are byte-identical between 6de2114 and 332e401; pinned copies/hashes are preserved. This does not prove the same runtime cause.

| Run/job | Verified observation | What remains unknown |
| --- | --- | --- |
| Push 46950318711 / 143709387351 (AMD64) | TestPodmanJournaledForward fails in 9.73s; five promoted records through container-start, volume-create201, then container-create request-write; no parsed response header, CID or ACK. Fixture deadline flagfalse. | Actual write completion, server receipt/commit and transport/identity cause. The trace records Write input **before** underlying Conn.Write returns, so it is not a successful-submission receipt. |
| PR 46949889083 / 143708085809 (ARM64) | TestPodmanLivePublicationFault fails in 5.73s in sync-before-exec setup; only intent/provider-gates-begin records, phaseintent, empty CID, null trace, deadlinefalse. Prior independent forward fixture completed in 98.2s. | Which current/preparation/readiness/dial predicate refused. The intended local publication fault has not been installed/exercised. |
| PR 46949888920 / 143708325486 (ARM64 phase) | Same early setup boundary at 6.42s, same two record kinds/null trace/deadlinefalse. Prior forward fixture completed in 101.6s. | Exact pre-allocation predicate/cause. No publication matrix case/checkpoint executed; its eight phase cases remain unrun in this failed shard. |

The two-record failures occur before a promoted volume-start intent and before any captured producer mutation. Read-only service/binding checks use other untraced connections, so null trace does not mean no service calls occurred. All failed reports say qualification_pass=false and preserve the dedicated profile rather than adopt/clean unknown forward resources. The inert record hash chains, binding, captured stdout byte/hash identity and every trace-prefix tail hash verify. These are diagnostic claims, not renewed journal custody or cleanup authority.

The 180s overall fixture budget was not exhausted. This does **not** exclude shorter dial/header/operation deadlines; the recorded generic errors discard that distinction. Server logs contain only controlled-service readiness and generic guard refusal; they do not identify a failed request or invariant. Post-failure role metadata does not establish the historical failing predicate. No task setup mistake or causal product defect is confirmed from these bytes. The successful opposite-architecture jobs show this was not universal per architecture; they do not settle these attempts.

## Historical comparison and actionable next diagnostic

The preserved 6de checkpoint (run 46916365823/job 143585348101) failed at 24.90s in `matrix normal pause prelude`, pending cancel:unpause-ack: nine records, running/pause pending, known CID, no pause POST. These new failures occur at allocation or earlier preparation. Their common generic guard message is insufficient to assert the same cause, a transient, or a timeout.

Keep every guard and deadline unchanged. For the next separately authorized diagnostic source, add bounded closed reason tags at current/preparation/transport stages: context or response-header timeout booleans, write return count/error class, whether a response header was parsed, and which postidentity/readiness/schema gate failed. Capture only fixed synthetic identifiers and safe reason codes, no raw provider bodies/credentials. Distinguish g.create from transition in the combined fault-setup assertion. Preserve the unknown-create barrier/no retry and original profile-retention gates. A failed local-fault prelude is incomplete coverage, never an intended-negative PASS.

The parent's separate six-native/manual/assembly and 16-PTY evidence is a different scoped result; this report does not rerun or certify it. Current backend and PR publication CI must still be reported red/incomplete. No full backend/fault/recovery/barrier/Podman Work or full-product qualification follows.

## Preserved bytes

Scratch evidence directory: `/workspace/scratch/anv-123-backend-review/`.

- Failed ZIP 15643274880: `d876e25e07f581449ea7d2d0646a7d6a8ae33db9d64da95a371e95ebe44514aa`.
- Failed ZIP 15642633328: `42470638eb17f9b11ea9fcabbfc4d7d27d5fc3f07fb4a9b2f6c784bfffc22b00`.
- Failed ZIP 15641889927: `a7e6e45c4da15364252d2a9ac6de85569708c890343004c601af82049d1dee2d`.

Raw connector job logs, decoded discovery/server/diagnostic files, metadata, source-tree binding and deterministic compressed copies under `preserved/` are hashed in `anv-123-backend-ci-failures.hashes.json`. Offline `proof.py` exits0. Historical comparison reads the existing 115 compressed discovery/summary; it is not a new historical remote qualification.
