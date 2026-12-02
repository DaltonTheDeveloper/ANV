# Forward-fixture F1 verification addendum

This supplements, without changing, `/workspace/scratch/anv-forward-prototype-fixture-review-52848bc.md` (original SHA-256 b15d67d46efbb9ae4449c62444e2634c7d7f57d1d46f10b37798a8d821b233d4). Initial finding history and original snapshot remain preserved.

Reviewed corrections over HEAD `4b7e98373ae8a8a01d6747139ef9a60e6526957e`; two corrected files were uncommitted when copied. Exact hashes below were independently rechecked against the shared files after tests. Final isolated snapshot: `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a`. No shared edits, delegation, daemon, network, privilege, commit or push. No actual native producer or failure/crash fixture was executed.

**F1 is fixed for all three confirmed cases.** The validator now requires monotonic prefix counts, per-record complete sync/close/directory publication before the next record's sync, all preflight replies before volume-begin publication, and exact exec-ID created/terminal inspect200 windows between their respective POST reply and ACK publication. Independent rerun of the preserved control script against the refreshed validator accepts the unchanged synthetic positive and rejects all original invalid variants:

```json
{
  "synthetic_valid_control": true,
  "all_exec_inspect_trace_omitted_accepted": false,
  "all_preflight_gets_after_first_post_accepted": false,
  "previous_ack_close_dirsync_after_next_post_accepted": false,
  "missing_begin_directory_sync_rejected": true,
  "wrong_post_begin_prefix_rejected": true
}
```

Additional independent narrow controls also pass:

```json
{
  "missing_created_inspect_rejected": true,
  "created_inspect_404_rejected": true,
  "missing_terminal_inspect_rejected": true,
  "terminal_inspect_404_rejected": true,
  "ack_directory_sync_before_close_rejected": true,
  "created_inspect_before_create_reply_rejected": true
}
```

These are evidence-parser acceptance/rejection tests using a previously independently Go-generated canonical24-record synthetic metadata history. They do not submit provider operations, prove runtime request order or qualify a barrier. No additional confirmed defect was found in the corrected bounded scope.

The fixture comment now accurately states that no body/error text is serialized; private bounded tee buffers can still hold some incoming/outgoing body bytes. A new failure-only defer prints an explicitly `INCOMPLETE_FORWARD_PROTOTYPE_DIAGNOSTIC_ONLY` object before Go removes t.TempDir. It contains known published record copies, safe trace, independent binding and phase/pending/failed/closed metadata; provider_order_qualified and cleanup_authority are false. This addresses loss of the known published prefix on positive-fixture failure. It deliberately does not preserve unpromoted/partial disk files, prove that a failed append returned successfully, certify dispatched handlers or implement future crash/fault evidence. Those limits remain necessary before the full fault matrix.

Static defer ordering places the diagnostic before deferred local g.close on a direct fixture failure. Calls that fail inside the controller already close through its failure path; all ordinary calls return before the fixture failure is raised. Trace uses its own snapshot lock. The new diagnostic submits no provider request and adds no cleanup authority. Success suppresses this incomplete diagnostic. Its actual failure/runtime behavior has not been executed by this reviewer.

## Commands and outcomes

- Independent preserved script copied to the new snapshot and pointed at the refreshed validator; AST extraction only, no harness main. `python3 /workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/independent-final-harness-controls.py` — exit0; results above. The initial snapshot/script were not overwritten.
- Additional missing-read,404/order controls — exit0, all six negative controls reject.
- Isolated `go test -race -count=1 -v ./internal/guard -run '^TestJournaledPodmanTracePrefixAndForwarding$'` — PASS, exit0,1.071s. Go1.27.4 Linux/amd64, inherited ANV_* removed, GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1. This test uses net.Pipe and synthetic disk metadata, not a live socket/service.

Actual corrected-source native qualification, full fault/crash/lost-reply matrix, action barrier, provider recovery/cleanup and public Work remain separate. Earlier source runs cannot qualify these corrected bytes.

## Exact corrected scope

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_provider_acceptance_test.go` | `21b2472db988beb65aae66ccdef8d6de4a3fc0887f3f2a47f5ab4055a4224f10` |
| `internal/guard/podman_operations_acceptance_test.go` | `140aa68e782f8e81f1e39632d65738671bf4f02a0205f73da276773773d24148` |
| `harness/podman_discovery.py` | `bdd38dfdda845a6d7e34aecd48a2c69070e889ad0407ed0c1188e4951976b84a` |
| `harness/native_core.py` | `d3fbdd6cc1b55352afe6f2147d9db97e526ec851393537b4a7de7322c334cab7` |

## Preserved verification evidence

- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/review-manifest.json`: `6a435a238eeb9bd6a206631d36ff844d3fea9bc35a8d7e5a028ad025040f06f7`
- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/review-final-harness-controls.log`: `9ce9125b55ac2e4fc727f183f26560c9a2667002f65081dc1f2e5665f53ef4b3`
- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/review-harness-controls.json`: `9ce9125b55ac2e4fc727f183f26560c9a2667002f65081dc1f2e5665f53ef4b3`
- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/review-refined-controls.json`: `7369ac15d213d1e33c03b5cf575394975e87478053f9c2eabf3e0c1ed2a671cb`
- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/review-final-go-tests.log`: `f1204032aef0e12bf05708e815d1b4dcfe0f476c05dd507ee1b1a64c7f691afb`
- `/workspace/scratch/anv-forward-fixture-final-review-gqpsa72a/independent-final-harness-controls.py`: `6da7c76b36252625a2391f6997f2c817e7778461e920648d6cc2413cae3046d0`
