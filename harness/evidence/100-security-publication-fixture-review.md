# Security review: two local-publication fault fixtures

Scope: new podman_live_publication_acceptance_test.go, validate_local_publication_fault and driver wiring, plus a bounded follow-up on the independent original-handle ownership correction. Shared baseline HEAD is46cf61e2b6ac4a78dfba9d61b929959e232ec65f; reviewed changes are uncommitted and identified by exact initial/final hashes below. Source snapshots were copied before controls. No shared edits, delegation, provider/daemon/network/privileged execution, commit or push.

**No unresolved confirmed defect remains within this bounded static/synthetic scope.** The initial check-name schema gap is preserved below, then independently verified fixed. No native positive/fault fixture, actual performance, real OS sync failure, lost reply, crash, barrier, recovery, cleanup authority or public Work qualification was executed by this reviewer.

## FixtureF1: positive kernel-check names (fixed)

The initial reviewed Python validator accepted a phase_observation.checks map with any eight unrelated names set true. The initial Go fixture likewise required only length8/alltrue. Independent synthetic positive controls reproduced acceptance after replacing the exact native check set with unrelated_0 through unrelated_7. This was a positive-control/evidence-schema gap, not a reproduced native phase/refusal failure. It is separate from the earlier basic-forward trace F1.

Initial fault fixture hash: `8b5762cc136352a369a40a539c41889b0ff5ba605a37a85ed082b9f574882e65`.
Initial harness hash: `b96500b826badf6006e5c51b34609a86524392da802cd9b008b4828f697c8513`.
Initial snapshot: `/workspace/scratch/anv-local-fault-fixture-review-0izz6daz`; independent control result phase_eight_unrelated_check_names_accepted=true remains preserved there.

Final Python requires the exact eight check names from measureKernel and every value true. Final Go retains length8 and requires each specific named value true, rejecting replacement/extra/missing names. Independent rerun against the refreshed copied validator changes the unrelated-map acceptance to false while both valid scenario positives still pass. The root had independently begun the Python correction; no sole-discovery or authorship claim is made.

## Static fault/control assessment

- Both probes create a new independently derived TX and explicit selected-service controller, then actually allocate/start and require its original native publication seal before injection. Canonical complete8-record startup is not replaced by a retrospective prefix. The trace tees the same authenticated request socket and reads disk prefix independently, with durability hooks following real successful file operations.
- sync-before-exec targets the ninth record by its exact basename. It calls the original real traced sync, copies the complete on-disk canonical begin bytes, then injects a synthetic return error. Expected state is8promoted records plus an unpromoted exec-create-begin tail, journal poison, closed failed producer, no exec-create POST and no usable result. This is an error after real sync, not proof of a genuine failing OS fsync or power-loss durability.
- phase-during-ack calls the original real directory sync for the tenth pause-ACK record, then explicitly administers an error-free unpause on the same known owned CID. A full actual kernelCheck must prove running/nonfrozen with the same original identity and all eight exact capabilities. Local ACK publication can promote, but the unchanged requested-phase full postcheck must refuse, leaving10records without poison and withholding success. This distinguishes metadata publication from a successful requested native postcondition.
- Administrator fault injection uses the separately selected actual API and is deliberately outside the producer request trace. It is not a compensating producer fallback. The phase fact plus fixed exact capability names is a positive control; the absence of a producer unpause is checked separately. No unknown handler is adopted or retried.
- After the expected refusal, the fixture requires the outer context still live, failed controller, cleared live eligibility, closed original session/journal, no further producer trace growth, withheld subsequent command/export and legacy cleanup refusal. Producer POSTs are exactly normal allocation/start (3), plus the acknowledged pause in the phase case (4). All traced requests have paired connection IDs and required statuses/prefix/durability ordering.
- Fresh fixture administrator teardown occurs only after local closure and checks no execBlocked plus ordinary known allocation/start receipts. Sync failed before dispatch; phase case has error-free pause and explicit test-admin unpause receipts. It revalidates exact ownership, uses the preexisting normal acknowledged teardown and never loads failed journal metadata to authorize action. This does not implement producer cleanup, lost/unknown request reconciliation or an action barrier.
- Driver invokes each exact fault test separately with the populated selected profile/image/TX/scenario, unchanged180-second Go and210-second subprocess budgets, exactly one distinct success row and PASS-duration marker. It validates scenario-derived TX, image and same-service/boot/profile binding before storing results/capability. An absent/skipped row fails. forward_pending is set before each call and cleared only after complete validation; failure leaves cleanup_ok=false and retains the dedicated profile rather than adopting derived names. Failure diagnostics are explicitly incomplete/non-authority and preserve the known published prefix/trace before t.TempDir cleanup, not unpromoted partial files or crash recovery proof.

## Separate original-handle ownership correction

A separate backend reviewer found that clearing eligibility then closing mutable owner fields could leak original captured handles or touch substituted fields. My prior implementation report had not confirmed that issue. This report preserves that provenance rather than retrospectively claiming the earlier scope found it.

The current owned reference survives clearing live eligibility. closeLocal closes the captured original data/lifetime/Parent/journal and marks the captured session closed, then keeps g.session/g.j associated with those original closed owners for repeat safety. It does not close the substituted foreign capabilities. liveMatches additionally requires live==owned and not closed. fail/close still initiate no provider request. Before successful capture, ordinary existing owner fields remain the custody path; this bounded correction does not claim arbitrary trusted-Go-memory tampering immunity.

Static inspection plus the selected original-handle regression verifies six substitutions (data/lifetime/Parent/session/journal/seal), exact original closure, repeat fail/close and foreign capability preservation. No successful native publication/refusal path is qualified by those synthetic handles.

## Independent commands and results

The two synthetic positive histories are based on independently Go-generated record shapes, updated only for deterministic scenario TX/kinds and rebuilt hash chains. A reviewer Go control independently re-parses exact canonical bytes with parseV2Record and applies the actual model for both histories. They are inert metadata/parser controls, not native resource evidence.

`python3 /workspace/scratch/anv-security-local-fault-final-7todd_8m/independent-final-fault-validator-controls.py` AST-extracts only the new validator (main never runs): exit0; both positives pass and all16 malformed variants reject. This includes missing injection, deadline, wrong poison/binding, missing begin durability, wrong route, absent unpromoted tail, still-frozen phase, wrong original identity and unrelated check-name set.

```json
{
  "sync-before-exec_positive": true,
  "sync-before-exec_not_injected_rejected": true,
  "sync-before-exec_deadline_rejected": true,
  "sync-before-exec_wrong_poison_rejected": true,
  "sync-before-exec_wrong_binding_rejected": true,
  "sync-before-exec_missing_begin_durability_rejected": true,
  "sync-before-exec_wrong_route_rejected": true,
  "phase-during-ack_positive": true,
  "phase-during-ack_not_injected_rejected": true,
  "phase-during-ack_deadline_rejected": true,
  "phase-during-ack_wrong_poison_rejected": true,
  "phase-during-ack_wrong_binding_rejected": true,
  "phase-during-ack_missing_begin_durability_rejected": true,
  "phase-during-ack_wrong_route_rejected": true,
  "sync_missing_unpromoted_tail_rejected": true,
  "phase_still_frozen_rejected": true,
  "phase_wrong_original_identity_rejected": true,
  "phase_eight_unrelated_check_names_accepted": false
}
```

Isolated Go1.27.4 linux/amd64; inherited ANV_* removed; GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1:

```
go test -race -count=1 -v ./internal/guard -run '^Test(PodmanLivePublicationOriginalHandleClosure|ReviewFaultRowsCanonical|JournaledPodmanTracePrefixAndForwarding)$'
```

PASS, exit0,1.419s. This compiles the new actual fixture but executes only synthetic handle/parser/net.Pipe controls. Actual TestPodmanLivePublicationFault is not selected. Root's broader make verify/CI results remain separate from this review.

## Provenance and scope limits

The earlier security implementation report was accidentally overwritten by a parallel backend draft, then reconstructed byte-for-byte from preserved generation/evidence. Both the original path and distinct `/workspace/scratch/anv-security-live-publication-implementation-review-46cf61e.md` now exactly match original SHA-2562913f59250ce4657612b4b1d6ed02a7e76465f7ffc51343cf6d2b73c327f9cda. The backend report has a distinct name. This uniquely named security report does not overwrite either history.

These two probes can qualify only the stated local refusal cases once actually run. They do not complete the full storage-fault/ACK/crash/delayed-handler/late-exec matrix, known-CID deletion barrier or recovery/public Work. API absence and local descriptor closure do not establish global process/FD/memory erasure. Native source-matched amd64/arm64 execution is still required; all complete-product gates stay unchanged.

## Exact final reviewed hashes

Final isolated snapshot: `/workspace/scratch/anv-security-local-fault-final-7todd_8m`. Shared hashes rechecked unchanged after these controls.

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_live_publication_acceptance_test.go` | `df1ba6d4979723008f5df1f2421ced78df291019b52ce47aedc90cd514da8e8d` |
| `harness/podman_discovery.py` | `80496425d94443cf234f6d30cc5ea9bfd587831beb44b0f4fde7ba031339f335` |
| `internal/guard/podman_provider_acceptance_test.go` | `007d32f4e12b3011464d80c0e258fca3b5e1171621beeff0d6027c9ae532883f` |
| `internal/guard/podman_live_publication.go` | `a759ef8a3157e1e67eac73b3b158f61595896eb0a90e1667796d183701598dec` |
| `internal/guard/podman_provider.go` | `febc7254b0a8c96e21aa7ae95ede8433edc522b76af87c39d177c8929606ed6b` |
| `internal/guard/podman_live_publication_test.go` | `f14e988a7a2e37ec2a5bbe4d96bf75e1da7d5da6e7acbf20c74855a216d581ca` |

## Preserved controls and hashes

- `/workspace/scratch/anv-local-fault-fixture-review-0izz6daz/review-manifest.json`: `3f085b39e5d4ab32da6a1ef44e4dca6e97863a43e5f0135988e4d19d60cba890`
- `/workspace/scratch/anv-local-fault-fixture-review-0izz6daz/independent-fault-validator-controls.json`: `7d1704e578ba0cb13a621d4f6553aa4a0983462d73899462304c5c223da1d86e`
- `/workspace/scratch/anv-local-fault-fixture-validator-controls.py`: `c31c66822da6a73f6eb4ad5de955e6475144afccbdbbe11f3f55445b2c1855f5`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/review-manifest.json`: `074585dde3a88f8431c6f9b0e40c6324a4f0f0880d6b5d1e8c92d777b177ac6f`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/independent-final-fault-validator-controls.py`: `377af74987642bc16647e4efca22d4e926955e2e516fff202562fa9ba33cbf13`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/independent-fault-validator-controls.json`: `70c22da70fabf1ce60f37a82982eeb543f55bc1e9788936111d75c20d676c7b5`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/independent-fault-positive-rows.json`: `724a39f19b605100c7c8e5151c1144df91f4a76177c0214fee980938ff434222`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/internal/guard/reviewer_security_fault_rows_test.go`: `6715d98a067343e19493fc14af17d4b074992e89588fe9bdc69a0be34ea820ad`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/review-final-validator.log`: `70c22da70fabf1ce60f37a82982eeb543f55bc1e9788936111d75c20d676c7b5`
- `/workspace/scratch/anv-security-local-fault-final-7todd_8m/review-final-isolated-tests.log`: `839163f165778975a10e15f8f1dd1d5304b484cfc862ce140ec34369c7c8d15a`
