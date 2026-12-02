# Early security design review: eight live event seams

Baseline `543d7dde306bcfec3b0288425e6bd73510908338` (operative product source b60 as identified by the parent). Read-only design/call-graph review before the proposed16-case native fixture. Inspected current local publication/storage/exec/controller and existing test/admin/protocol paths. No implementation, shared edits, delegation, tests, daemon, network, privilege, commit or push. This does not qualify any proposed case or the full fault/barrier/recovery matrix.

The two LOCAL-only modes can be tested across all eight seams without granting product recovery authority. A fresh test-only administrator may normally tear down the independently known exact resource in the tightly bounded receipt cases below. A later Present/CanRemove observation alone cannot establish that scope; ambiguous receipt, partial start submission, missing terminal proof, changed binding or unexpected activity must retain the entire dedicated profile. Existing provider deletion/completion/recovery remains disabled.

## Seam facts and expected boundaries

Each case starts a new independently derived TX, real source-free fixed container and original measured live session, with its exact native-start locator/Parent published. Counts below assume the existing8-record startup, one exec for exec cases, and one normal pause setup for unpause cases. No other command/background process is introduced.

| Target event | Target record count N | Producer mutating POSTs before fault | Independently known exec/phase fact | execBlocked after refusal |
| --- | --- | --- | --- | --- |
| exec-create-begin | 9 | 3 (volume/create, container/create, start) | No exec-create or exec-start dispatched | false |
| exec-create-ack | 10 | 4 (plus exec-create201) | Exact created exec ID/config inspected; no exec-start dispatch | true |
| exec-start-begin | 11 | 4 | Same acknowledged created exec; no exec-start dispatch | true |
| exec-terminal-ack | 12 | 5 (plus upgraded exec-start) | Full finite IO and exact terminal inspect completed | true |
| pause-begin | 9 | 3 | Still the known original running phase; no pause dispatch | false |
| pause-ack | 10 | 4 (plus pause204) | Requested paused native proof before ACK publication | false |
| unpause-begin | 11 | 4 (includes normal setup pause) | Known paused phase; no unpause dispatch | false |
| unpause-ack | 12 | 5 (plus unpause204) | Requested running native proof before ACK publication | false |

Expected record-state tuples follow the existing model: exec-create begin sets pending exec-create; created ACK retains its exact execution ID/pending exec-created; start begin sets pending exec-start; terminal ACK clears that active ID/pending. Pause ACK changes running/pending pause to paused/empty; unpause ACK changes paused/pending unpause to running/empty. Do not use the disk record-state tuple as proof of the actual process phase.

For directory-error mode, invoke the original real directory-sync/trace first, capture the exact complete new record from disk, then return the synthetic error before append replay/promotion. Expect N-1promoted records, complete unpromoted N, permanent journal poison and failed closed owner. This is an injected error after real sync, not an OS power-loss/failing-sync experiment.

For operation-child cancellation, call only a child cancel at that same seam, return nil, and let unchanged append/replay promote the complete Nth record. The fresh context postcheck must then fail. Expect Npromoted records, no journal poison caused by cancellation, a failed closed owner and no usable result/next action. Prove operation child Err==context.Canceled and outer fixture Err==nil; DeadlineExceeded or merely reaching some earlier failure is not this control. The controller's own failure may subsequently cancel its lifetime as designed, while the independent outer administrator context remains healthy. Do not modify the appender to manufacture the expected state or skip normal postchecks.

## Independent receipt requirement for administrator scope

For exec-create-ACK directory error, j.state.execution is still empty and g.execFinite intentionally returns a zero result. For terminal-ACK cancellation, promotion clears the active execution ID and the wrapper again returns zero. Therefore the administrator must retain the actual original validated exec201 receipt/known ID and its prestart ID/CID/argv/flags inspection independently of those fields. Do not choose an ID solely from an unpromoted tail, a loaded journal, a later list/name lookup or a new Present response.

A safe fixture capture can retain only the typed full ID and request/config association from the original actual receipt/prestart-inspect path on the same authenticated connection. It need not serialize raw bodies, error text, arbitrary argv or credentials. The existing independent trace of the exact original prestart GET is additional association evidence; it is not permission to substitute a different ID or infer success from later inspect. Compare captured receipt ID with every journal/trace occurrence; candidate/error receipts remain ineligible. Keep the producer result zero and execBlocked unchanged after failure and after administrator teardown.

For a known never-started exec, require original successful201 plus successful exact created inspect before the seam, and prove no exec-start request bytes could be sent. Zero *completed header trace rows* is not sufficient if a partial request was possible: the current tee logs a request only after a full header is collected. The fixture must also attest the gate short-circuits before start transport and observe no start connection/write attempt, including partial-header attempts. A fresh exact exec inspect must bind ID, CID, the fixed argv/order, user/TTY/privilege/stdin/stdout/stderr/detach policy, Running=false, CanRemove=false, PID0 and the created-state exit convention. It cannot replace original receipts or settle an unknown submitted start.

For the terminal seam, require the original exec-start transport, full bounded framing/EOF, joined input pump, exact terminal inspect before entering the fault hook and original native custody. Fresh administrator inspect must bind the same original ID/CID/config, Running=false, CanRemove=true, PID0 and the expected terminal code. Use a fixed finite command with no detached/background subprocess; preferably nonempty fixed stdout/stderr or an equivalent same-command healthy control, so result withholding is not inferred solely from an already empty result. Keep full terminal/protocol checks unchanged. PID0/CanRemove does not prove absence of descendants, daemon handlers or a deletion barrier; it only supports this normal explicit fixture-admin action.

For exec-create-begin and pause/unpause seams, original normal allocation/start and any exact preceding transition receipts plus requested native checks establish the intended fixture phase. Fresh container/volume ownership/static-policy inspection under the unchanged binding remains required. Never reset the failed producer's flags or flip immutable mode. Construct a fresh test-only normal lifecycle with only those independently known resource receipts after all original IO/data/candidate/session handles are closed. This is an explicitly authorized synthetic administrator action, not a generic API for creating a cleanup client from failed journal state.

Normal administrator force teardown of a paused own container may resume its existing processes as part of the existing backend path; keep the offline/native isolation and that limitation explicit. No new producer compensating pause/unpause/stop/delete is allowed. If normal administrator removal fails or its result is lost, retain evidence/profile and fail the case; do not retry or adopt through Present. The existing080 action/removal barriers remain mandatory before product recovery or deletion integration.

## Non-vacuity and failure evidence

- Exact16(case kind, local mode) pairs, each unique and present once, bound to its own deterministic TX and same selected service/boot/profile/image. Require exactly one targeted injection after its actual directory-sync event, the exact raw file identity/hash chain and the correct promoted/unpromoted split. Never hit an earlier similarly named file or call the hook retrospectively. Fixture setup/prefixes remain actual request ordered.
- Independent request/response and durability traces must preserve full prior publication before each later action, all normal preallocation GETs, exact route/status/connection pairing and correct native-start association. For terminal cases require the exact created and terminal exec-inspect windows, not merely101/EOF. For no-start cases prove zero partial/complete start submission as above. Administrator reads/teardown have their own labelled trace; they must not be counted as producer continuation or disappear into a claim of global service silence.
- Assert caller error and entirely unusable command result (no terminal approval/output/stderr/usable success metadata), export refusal and zero later producer dial/write/mutation. Exercise subsequent command, transition, export and legacy cleanup refusal; take before/after trace snapshots. Original eligibility stays erased, owned handles demonstrably closed and repeat close does not touch foreign capabilities. Session.closed alone is weaker than checking the captured original data handle/current closed custody; do not claim global OS FD/RAM erasure.
- Error rows preserve complete unpromoted bytes plus poison facts; cancellation rows preserve the complete promoted claim and child-cancel evidence. Reopening never resumes Work or supplies deletion/ACK authority. All partial/unpromoted metadata are diagnostics, not resource ownership. Missing/duplicate/incorrect raw record, hash, binding, ID, phase or expected flag fails qualification.
- Outer context180s and driver210s remain unchanged for each independent invocation. Child cancellation must not cancel the outer test/admin scope. Do not share one expiring180s context across all16cases or obtain passing results by starting an unbounded/new teardown deadline. No cached check, scope reduction, skipped seam or weakened transport/native predicate.
- Separate healthy positive evidence must show the same fixed workflow succeeds without injection, and the actual directory callback/terminal-check seams are reached. Negative parser controls must reject injection-not-reached, wrong mode/kind/TX/receipt, missing raw tail, incorrect promotion/poison/blocked state, partial start dispatch, absent terminal inspect, zero positive control capability, substituted original handle/binding, later producer IO and false cleanup/barrier claims.

Driver pending retention is set before every process and cleared only after complete success-row validation and explicitly qualified administrator teardown. A test skip, timeout, missing/ambiguous marker, invalid row, unexpected network error or failed admin leaves cleanup_ok=false and retains the dedicated profile. It must never reconcile failed forward resources by derived name or delete their profile merely because the outer legacy lifecycle completed.

## Disposition and remaining limits

Under those constraints the proposed administrator scope is justified for the stated known local-storage/cancellation cases. If independent original receipts cannot be retained or zero start submission/full terminal completion cannot be established, the correct disposition is whole-profile retention; do not design a weaker fallback. This matrix does not test lost/unknown network replies, delayed create/start/exec/delete, partial upgraded streams, crashes/power loss, general subprocess quiescence, API-absent deletion, no-further-action barriers or public Work/recovery. All such flags remain false even after all16 local cases pass. Actual source-matched native amd64/arm64 execution is required before claiming even this bounded matrix.

## Exact baseline source hashes

| File | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `internal/guard/podman_provider.go` | `febc7254b0a8c96e21aa7ae95ede8433edc522b76af87c39d177c8929606ed6b` |
| `internal/guard/podman_live_publication.go` | `a759ef8a3157e1e67eac73b3b158f61595896eb0a90e1667796d183701598dec` |
| `internal/guard/podman_exec.go` | `3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4` |
| `internal/guard/podman_journal_model.go` | `bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4` |
| `internal/guard/podman_journal_store.go` | `7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64` |
| `internal/guard/podman_operations.go` | `23d201043064a2389cf4012204196c666f3c476f3cf81f5c8cd98156a19465cd` |
| `internal/guard/podman_provider_acceptance_test.go` | `007d32f4e12b3011464d80c0e258fca3b5e1171621beeff0d6027c9ae532883f` |
| `internal/guard/podman_live_publication_acceptance_test.go` | `df1ba6d4979723008f5df1f2421ced78df291019b52ce47aedc90cd514da8e8d` |
| `docs/design/PODMAN_V2_PROVIDER_GATES.md` | `a0aff9e411fc72b49b256bec459b803f551afb9003d4f4a7bd12db0b43150d6d` |
| `docs/design/PODMAN_PROVIDER_PROTOCOL.md` | `f1308f4f82a6f44f6dcc04a6f5253ba5f9270a2bd708a4af3f02039b962444fc` |
| `harness/evidence/080-early-v2-provider-recovery-review.md` | `4fad65b68911e4faa42a02c3ac75223669b7d3e16e29ad69e5564b09b9fba483` |

No proposed matrix case was executed in this review.
