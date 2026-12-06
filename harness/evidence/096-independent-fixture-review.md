# Bounded basic forward-fixture/harness review

Shared HEAD at capture was `52848bc60d9970a1ada3f6286710c9822b73c557`; reviewed files were uncommitted and are identified by exact hashes below. Source was copied before testing to `/workspace/scratch/anv-forward-fixture-review-g0nut4m4`. Review scope: new `podman_provider_acceptance_test.go`, its main acceptance wiring, `validate_forward_prototype`, and eight native-core required markers. Controller/model files were copied/hashed only as necessary compilation/call-graph context; earlier094/095 implementation findings remain separate. No shared edits, delegation, daemon, network, privilege, commit or push. Only synthetic canonical metadata, temporary private files and a net.Pipe were executed.

## Confirmed finding F1: incomplete trace rejection

The current Python validator accepts evidence that omits required exec-state reads or moves steps across durable-publication boundaries. Independent controls used a real Go-generated canonical24-record provider metadata history, then an explicitly synthetic positive request/durability trace. The positive passes. These mutations also pass when they should be rejected for the corresponding claimed proof:

1. Remove every exec-inspect GET request/response pair and renumber remaining connection IDs. The report still declares three terminal commands, but the validator no longer requires evidence of any created/terminal exact exec inspect.
2. Move all three preallocation GET pairs after the first volume-create POST/response. Required preflight resource/status tuples still exist, but are no longer checked to precede allocation.
3. Move the preceding volume ACK's file-close and directory-sync after the following container-create POST/response. Per-record durability-stage order and each next begin's own directory-sync still pass; full ACK durability is not required before the next action begins.

Positive controls additionally show that removing a begin directory-sync and changing a POST's prefix to the wrong count are correctly refused. This is a bounded evidence-validation gap, not a demonstrated error in actual producer order, native daemon behavior, the security boundary or cleanup. No native prototype has been executed by this reviewer, and full provider qualification remains false.

Recommended correction: require monotonic prefix counts for this serialized fixture; every record's sync→close→directory-sync must complete before any event for the next record; explicitly place all three preflight GETs before the first volume-start publication/request. For each unique exec ID require one created-inspect200 between create response and create-ACK publication, and at least one terminal-inspect200 after upgraded start response and before terminal-ACK publication, with the appropriate pending prefix. Continue allowing bounded terminal polling. Reject unknown/misplaced exec-inspect traces/statuses. Preserve the negative controls as regressions. Fix not yet verified in this report snapshot.

## Static disposition and limits

The disk-prefix reader avoids touching mutable j.records/state on the HTTP writer goroutine and uses canonical record replay/native file identities. Its hash/count/state is compared with final exact record bytes; file sync/close/directory hooks follow successful real operations. The tee forwards the original connection returned by authenticated api.dial, rather than substituting a service/proxy. It captures the prefix before first Write and logs only method/resource/status/durability metadata. Its bounded private byte buffers can temporarily contain body or stream bytes; accurate wording is no bodies *serialized*, rather than no body bytes captured in memory.

Mutex ordering inspected does not show an inversion: connection lock may acquire trace lock; the reverse ordering was not found. Connection-ID allocation/snapshot use trace lock and response/request pairing uses connection lock. The isolated memory-connection test passes under race detection. This does not exercise real net/http scheduling or prove all native lifetime/race paths.

The basic fixture explicitly performs24 records, three commands0/1/124, retains the original session object/identity through pause/export/unpause and closes local handles. The immutable producer refuses legacy remove/removeContainer. A separate fresh fixture administrator is constructed only after healthy completion/closure, validates ordinary known receipt flags and ownership, then uses existing ordinary acknowledged teardown. It is outside the producer trace and is explicitly labelled. No unknown producer outcome is promoted by this successful-path administrator control. No barrier, recovered Work, provider deletion/completion or full fault qualification is claimed; all such report flags remain false.

The native-core additions require four provider model groups, three controller groups and the trace unit marker in actual uncached native output. They do not make those unit groups actual provider proof. The main fixture still requires the previous18 controls and adds one separately named basic prototype check.

Before extending to faults: journal storage currently lives under t.TempDir, which Go removes on failed-test cleanup, and the forward evidence map is returned only after success. Pending-prefix/native-identity evidence therefore needs a separately retained failure artifact for future crash/lost-reply/publication-fault cases. The existing positive-only/full-fault=false scope must stay explicit until those paths are implemented and actually tested.

The traced dial hook covers this fixture's lifecycle/exec/archive request path. Native helper reads and the administrator's independent teardown are intentionally outside it; it is not a global service traffic monitor. `producer_cleanup_requests=0` is supported by that closed producer trace plus implementation mode refusal, not a claim that no daemon-internal bookkeeping or unrelated trusted administrator request occurred.

## Commands and actual outcomes

In isolated snapshot, Go1.27.4 Linux/amd64, inherited ANV_* removed, GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1:

```
go test -race -count=1 -v ./internal/guard -run '^Test(JournaledPodmanTracePrefixAndForwarding|ReviewExportForwardRecords)$'
```

PASS, exit0,1.355s. The reviewer-only export generates canonical synthetic24-record metadata; it submits no provider request. Trace forwarding test uses net.Pipe only.

```
python3 /workspace/scratch/anv-forward-fixture-harness-controls.py
```

Exit0. Validator function is AST-extracted from the copied harness (main never invoked). Results:

```json
{
  "synthetic_valid_control": true,
  "all_exec_inspect_trace_omitted_accepted": true,
  "all_preflight_gets_after_first_post_accepted": true,
  "previous_ack_close_dirsync_after_next_post_accepted": true,
  "missing_begin_directory_sync_rejected": true,
  "wrong_post_begin_prefix_rejected": true
}
```

Controls/script are outside the repository. They are synthetic acceptance/rejection probes, not actual service or cross-platform evidence. Native rootful Linux execution, actual request/event ordering and all crash/lost-reply/ACK-fault/barrier/recovery/Work claims remain unverified by this review.

## Exact reviewed hashes

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_provider_acceptance_test.go` | `9e328690645dd5dc3ec99c5ae0bdf1a83b6ac7d35f02a1b6ce5bdef14772f166` |
| `internal/guard/podman_operations_acceptance_test.go` | `140aa68e782f8e81f1e39632d65738671bf4f02a0205f73da276773773d24148` |
| `harness/podman_discovery.py` | `5d30c39dd38c296d837404e6d7f9437deda8a9522ef9ad20f7ee11c4342cb993` |
| `harness/native_core.py` | `d3fbdd6cc1b55352afe6f2147d9db97e526ec851393537b4a7de7322c334cab7` |
| `internal/guard/podman_provider.go` | `c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c` |
| `internal/guard/podman_exec.go` | `3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4` |
| `internal/guard/podman_operations.go` | `23d201043064a2389cf4012204196c666f3c476f3cf81f5c8cd98156a19465cd` |
| `internal/guard/podman_journal_model.go` | `bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4` |
| `internal/guard/podman_journal_store.go` | `7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64` |

Full snapshot manifest: `/workspace/scratch/anv-forward-fixture-review-g0nut4m4/review-manifest.json`.

## Preserved evidence hashes

- `/workspace/scratch/anv-forward-fixture-review-g0nut4m4/review-go-tests.log`: `57bb85c026d8d6506bb6e5ae0522f19b4f86b9fce4b73023cbee46800dcf10ee`
- `/workspace/scratch/anv-forward-fixture-review-g0nut4m4/internal/guard/reviewer_forward_fixture_test.go`: `dad685b033225915dc93a5ce70657e05e6d628df01dc5be32c60d6b6431a702a`
- `/workspace/scratch/anv-forward-fixture-harness-controls.py`: `52194818bc0f0e53eba1a45445d198b56159e12479956fd778a34e54882b7d3b`
- `/workspace/scratch/anv-forward-fixture-review-g0nut4m4/review-harness-controls.json`: `c1acf813ac85cf24544eb09467b8c3bbd461bdbe94ca779d1f0896641961ec18`
- `/workspace/scratch/anv-forward-fixture-review-g0nut4m4/synthetic-validator-positive.json`: `57b1f1057a80dd69380cdb1edda84fbac3bef21414d5dde75680ee68f2fcc8bc`
