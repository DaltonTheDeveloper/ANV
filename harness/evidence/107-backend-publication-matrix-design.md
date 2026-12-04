# Early bounded publication-matrix harness review

The updated design is suitable to implement with the requirements below. The initial aggregate-budget concern is resolved by the dedicated new 60-minute job cap. This is an early read-only design review, not implementation or native qualification. Administrative treatment of `execBlocked`/normal receipts remains the separate security review; no cleanup authority is approved here.

Exact reviewed baseline: `543d7dde306bcfec3b0288425e6bd73510908338`; source hashes in `anv-backend-publication-matrix-design-hashes-543d7dd.json`. Read current workflow/harness, two existing fault fixtures, provider/publication/exec/storage/trace code and qualification105. No shared changes, provider/daemon/network/privileged actions, credentials, project data, tests against actual services or delegation were used. No matrix implementation existed in this review scope.

## Budget and selection

Two shards (`exec`, `phase`) by two architectures is a reasonable small grouping. Each shard has exactly eight cases: four fixed event kinds by two fixed fault modes. Existing normal workflow remains15minutes; all old/new fixture contexts180seconds and process caps210seconds remain unchanged. Eight new process allowances alone total28minutes, so the original15-minute aggregate proposal could interrupt Python failure handling and upload before any per-case timeout. The updated new-only60-minute aggregate cap allows approximately42minutes for the twelve baseline/matrix finite process allowances plus18minutes for setup/miscellaneous/cleanup/upload. This is an allowance calculation, not a prediction or proof against arbitrary runner slowdown. Qualification105 reports baseline basic loops about92–103seconds and existing faults about21–29seconds; no timing for these new cases is established.

Reject `--publication-shard` without managed mode before resource setup. Choices and case order must be closed; the normal default executes exactly its old work. Every shard still requires the full managed baseline, basic loop, two existing faults, and all ordinary later baseline caps. Removing only the added matrix branch should preserve old harness behavior. A selected-shard pass is not a complete16-case pass: aggregation needs both exact shards for each architecture and source; keep full fault/crash/lost-reply/barrier/recovery/Work claims false.

## Exact expected local states and mutations

Use one fresh controller/transaction and original held session per case, with the transaction derived from a distinct domain plus event, mode and original synthetic transaction. Hooks must be one-shot and match exact target sequence and event, after the real directory sync succeeds. An earlier real IO error must not count as injection. Unpause cases first perform an ordinary complete producer pause; never fabricate its journal prefix or use an administrator action as that prelude.

Sequences below are zero-based. A directory-error case retains exactly `s` promoted in-memory records plus the complete canonical physical target record at sequence `s`, and logical journal poison. A cancellation case returns nil from the sync hook, allowing normal storage replay/promotion, and retains exactly `s+1` records including the target, without poison. Both must refuse the operation and close/invalidate original custody.

| Target event | Sequence s | Directory-error records | Cancellation records | Producer POST count |
| --- | ---: | ---: | ---: | ---: |
| exec-create-begin | 8 | 8 | 9 | 3 |
| exec-create-ack | 9 | 9 | 10 | 4 |
| exec-start-begin | 10 | 10 | 11 | 4 |
| exec-terminal-ack | 11 | 11 | 12 | 5 |
| pause-begin | 8 | 8 | 9 | 3 |
| pause-ack | 9 | 9 | 10 | 4 |
| unpause-begin | 10 | 10 | 11 | 4 |
| unpause-ack | 11 | 11 | 12 | 5 |

The initial three POSTs are volume-create, container-create and start. Exec-create adds one POST; attached exec-start adds one, with101 never treated as a terminal ACK. Phase pause/unpause add their actual successful POSTs. Validate exact routes/IDs/statuses and request/response pairing and directory-sync order, rather than just a total. Each raw record/tail must pass canonical schema, full self/file/link/hash, binding/CID and expected state checks. Retain the actual captured physical tail before handles close; neither a generated reconstruction nor an absent tail is a positive control.

Known exec receipts must remain separate from journal active-execution state. Created ACK/start cases require the exact ordinary201 receipt and bound created inspect; terminal ACK cases additionally require101 plus an independently bound terminal inspect. Promoted terminal ACK clears active execution, which must not erase the independently known receipt or imply a usable producer result. An unpromoted receipt-bearing tail is not provider authority. Unknown allocation/start/lost-reply paths are outside this design and must stop/retain rather than be reconciled by absence or name.

## Refusal, cancellation and retention controls

For cancellation, cancel only a child operation context at the target hook; assert `context.Canceled`, outer fixture context still live, exactly one injection and no deadline failure. Use the still-live outer context for all subsequent failed-controller probes. A refusal using the already canceled context would be vacuous. For directory errors, the operation/outer context must remain live so the real injected local error is the refusal cause. Assert controller failed, live association nil, exact original ownership closed and journal closed independently of return status.

Require no usable result (including receipt/ID/wire fields, terminal/output/stderr), no export and no subsequent producer action/publication. Probe an otherwise supported operation for the actual phase: running permits exec and paused permits unpause; an invalid transition or pending journal state must not be the sole negative control. Preserve the distinction between producer trace and explicit fixture observation/administrator work. Current trace tees `w.requestDial` and journal ops, while full current/native GETs use `a.dial`; unchanged trace alone is not an instrumented count of every API read. Combine strict failed/closed flags and static early-refusal guard evidence, or extend measurement before claiming measured zero all-IO.

Set `forward_pending` before each invocation and clear only after exactly one success marker/PASS line, correct event/mode/transaction, all raw/trace checks and separately validated ordinary-receipt administrator teardown. Any timeout, missing/duplicate/mismatched marker, unexercised hook, unexpected promotion/state, extra request, cleanup failure or incomplete case keeps it set, stops the shard and retains the exact profile. Do not register derived matrix names in generic cleanup or clear `execBlocked` to synthesize authority. No failure defer may compensate for ambiguous requests. Receipt/admin details remain conditional on security review.

`publication-checkpoint.json` is progress only: bind source/architecture/shard, exact eight expected IDs, an ordered completed prefix without duplicates, and the one pending next case. Its qualification field is always false. Write before dispatch inside the ordinary protected main path; required write failure must fail before dispatch and still reach existing finally guards. Avoid a new unguarded checkpoint write ahead of retention in finally. Missing/torn checkpoint, job cancellation or unrun tail stays incomplete. Only the final exact-eight validated report plus complete baseline caps may qualify the shard; never infer pass from baseline markers or partial progress. A checkpoint or parsed record is never cleanup/adoption authority.

## Required implementation controls

Before native runs, synthetic parser/selection tests must reject wrong/duplicate/missing event-mode pairs, swapped shards, inconsistent source/architecture/binding/TX, incorrect canonical/unpromoted/promoted counts or links, ACK-like101-only receipts, extra or mismatched request/response pairs/POSTs, untriggered hooks, Boolean/integer schema coercions, skipped/missing/duplicate PASS or JSON markers, nonzero/timeout producer, false teardown, and partial checkpoints presented as qualification. Failure-reachability controls must prove no next case executes and existing retention survives even service-exited/None branches and diagnostic errors. Normal-mode AST/behavior comparison should establish unchanged defaults, baseline probes, deadlines and cleanup. Actual source-matched two-architecture shard runs and artifact/source validation remain required; successful scoped16-case coverage does not qualify crash, lost-reply, late action, native barrier, recovery or public Work.
