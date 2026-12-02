# Security implementation review: publication matrix fixtures

Uncommitted test-only implementation over `543d7dde306bcfec3b0288425e6bd73510908338`. Final source copied before controls to `/workspace/scratch/anv-security-publication-matrix-review-zv3eyk8t`. Scope: new podman_publication_matrix_test.go observer/plan and podman_publication_matrix_acceptance_test.go, using existing trace/exec/controller as context. Product files were not edited by this reviewer; proposed Python validator/driver wiring is a separate backend-review scope. No delegation, daemon, external network, privilege, commit or push.

**No unresolved confirmed defect remains in this bounded static/isolated-test scope.** One image/command integration issue was identified and corrected before native execution; history below is preserved. No actual16-case native matrix, administrator teardown, timing, full fault/barrier/recovery or public Work qualification was executed here.

## MatrixF1: image command mismatch (fixed)

The first static view executed/validated /bin/true. The actual scratch image recipe at543d7dd copies only /bin/tar, /bin/sleep and /bin/sh (recipe SHA-256 cbd795c53e8776feeea6af55ce6f460be85dec2bbd65551e0ea83a42b2ad9137). The terminal case therefore could not establish the expected healthy code0 with that image; this was a static fixture integration finding, not a reproduced native failure. Root confirmed the mismatch and changed producer/admin/probes consistently.

Final publicationArgv uses the already-provided /bin/sh with a fixed finite script emitting nonempty synthetic stdout and stderr, then exit0. Fresh administrator exec inspection validates that exact ordered argv/config. Full original output is independently captured and decoded before administrator teardown, so a zero producer result after terminal ACK failure is not a vacuous empty-output check. Exact final file hashes below identify the corrected source; no initial native failure is claimed.

## Same-connection observations and limits

The observer wraps only the original authenticated request connection. A nonempty Write increments attempted-call/byte facts before delegation, then records actual returned bytes and any error/short return. Dials increment before actual selected-service dial. The fixture requires total dial and nonempty-write connection sets equal the complete request set, no errors and attempted/returned byte maps equal. Therefore a partial header hidden from the header-only trace or an unused/failed dial prevents administrator qualification.

The request trace remains independently read from disk before first write. No mutable j.records/state is read by the HTTP writer. Connection/capture snapshots use connection locks, releasing them before the wire lock; Write releases the wire lock before delegating into trace locking. No lock inversion was found. Snapshot maps/slices are deep-copied. This static/race scope does not prove real HTTP scheduling or service behavior.

For exec-create, the observer parses the original POST's full-CID route and the same connection's201 body. It accepts bounded<=1024-byte strict candidate JSON only after complete HTTP length/chunked framing, or genuine wire EOF for close-delimited bodies. In-memory bytes.Reader EOF cannot substitute for that close. Truncated, oversized, duplicate-ID/malformed, encoded and trailing data controls refuse. It retains the actual ID/body/CID/connection association; administrator selection does not come from an unpromoted tail or a later Present lookup.

For exec-start, it requires the known full exec-ID route, genuine observed underlying EOF, exact accepted101 header schema and complete multiplex framing with the exact fixed nonempty stdout/stderr. It stores the original full response/actual byte count. Actual response byte count must equal captured length, preventing the inherited32KiB capture cap from turning a valid prefix into a purported full transcript. The new capped-prefix control deliberately aligns a complete valid prefix before extra frames and must refuse. This is finite fixture evidence, not general PTY/online stream support.

Fresh framed-message receipt capture need not wait for wire EOF when explicit framing already defines complete201 content. The close-delimited and upgraded-stream cases specifically do. The seam can only be reached after the production operation and exact prestart/terminal checks succeed; observer receipts alone do not grant a product capability.

## Case/admin/failure assessment

The closed plan is exactly eight permitted event kinds times directory-error/cancel. Its index, expected POST count, physical running/paused state and unpause prelude match the early design. Each case uses a new derived TX, real ordered allocation/start/original native capture and a single matching actual directory-sync hook. Error mode returns a synthetic error after real sync before promotion; cancellation cancels only the operation child and returns nil, allowing unchanged storage to promote before the context postcheck refuses. Actual rows must show the expected raw tail/count/poison/cancellation facts. No simulated OS power loss or lost network reply is claimed.

The fixture requires failed controller, closed captured original owner capabilities, correct promoted/unpromoted split, live outer context and zero command result/transition success. It checks original data handle and lifetime/Parent refusal, further supported command/transition/export and immutable cleanup rejection, plus unchanged producer trace/wire facts. Error/cancel exec ACK/start/terminal cases retain execBlocked; it is never cleared to permit administration.

Before a fresh test-only normal lifecycle is constructed, cases with an exec must have one independently retained original201 ID/CID and the known prestart GET. Never-started cases require no start dispatch; terminal cases additionally require exact original stream receipt, terminal-inspect trace and a fresh exact ID/CID/argv/policy/PID0/CanRemove/code0 inspection. Dial/write accounting closes the partial-header gap. Fresh native phase checks require the original identity, exact8named capabilities and same current independent service/boot/profile/image/TX binding. Any ambiguity fails before teardown.

Normal administrator teardown is separate from the failed immutable producer and uses only original known allocation/start receipts after local closure. It neither reopens journal state as authority nor resumes the blocked exec. The tested fixed command has no background child. It does not establish absence of all daemon handlers, descendants or OS references; PID0/CanRemove are not a deletion barrier. Full fault matrix/action barrier/provider recovery/Work flags stay false. A failed/ambiguous administrator result must retain the dedicated fixture under the separately reviewed driver policy.

Each actual test has the unchanged180-second outer context. Parent cancellation is not inferred from the controller's private lifetime cancellation; operation-child/outer outcomes are checked separately. Native case invocation/210-second driver and aggregate row association belong to the backend harness review, not this report.

## Independent controls and actual outcomes

Source was copied before testing. Go1.27.4 linux/amd64; inherited ANV_* removed; GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1:

```
go test -race -count=1 -v ./internal/guard -run '^Test(PublicationMatrix|SecurityMatrix)'
```

PASS, exit0,1.174s. Product portable groups execute the closed16plan, length/chunked/close-delimited201 and truncated/malformed controls, partial-header accounting, genuine memory-connection EOF, complete101 output, truncated frame and capped-prefix controls. No TestPodmanPublicationMatrix selector executes.

Reviewer-only controls additionally execute:

- synthetic zero/short write with nil error, full bytes with error and full successful-write positive, checking the actual returned-byte accounting even when a complete header trace was logged before delegation;
- bounded/malformed201 body, duplicate ID, truncation, extra bytes, encoding, wrong method, count mismatch and close-without/with observed EOF;
- valid stream plus no observed EOF, incomplete captured prefix, nonzero reserved frame bits, partial next header and unexpected additional output.

Direct parser controls assign synthetic observer facts; the product net.Pipe controls exercise actual in-memory Read/EOF behavior. Neither is a native Unix service or actual fault injection. All added source/logs remain outside the shared repository. Actual source-matched native amd64/arm64 cases are still required, and no complete-product gate is passed by these unit results.

## Exact final reviewed sources

Shared scoped hashes rechecked unchanged after controls. Python validator/wiring and any later edits are excluded.

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_publication_matrix_test.go` | `e8a8446c16841365ef7999d1aa67bb0be417cba8fc3f2ecf421bfb0949f905af` |
| `internal/guard/podman_publication_matrix_acceptance_test.go` | `57119618999fd63d0668a2ed26fdc833db5719817cb6202900c1525e089e27fb` |
| `internal/guard/podman_provider_acceptance_test.go` | `007d32f4e12b3011464d80c0e258fca3b5e1171621beeff0d6027c9ae532883f` |
| `internal/guard/podman_exec.go` | `3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4` |
| `internal/guard/podman_provider.go` | `febc7254b0a8c96e21aa7ae95ede8433edc522b76af87c39d177c8929606ed6b` |
| `internal/guard/podman_live_publication.go` | `a759ef8a3157e1e67eac73b3b158f61595896eb0a90e1667796d183701598dec` |

## Preserved evidence

- `/workspace/scratch/anv-security-publication-matrix-review-zv3eyk8t/review-manifest.json`: `ddede74ced225e7ab47d45b234e9554690e960e0a456a0fc97cfab2fa22b109c`
- `/workspace/scratch/anv-security-publication-matrix-review-zv3eyk8t/internal/guard/reviewer_security_matrix_shortwrite_test.go`: `beb2205f7c439394b81b5432ae6d09819532b21d4a6817eacf33621a43da41f3`
- `/workspace/scratch/anv-security-publication-matrix-review-zv3eyk8t/internal/guard/reviewer_security_matrix_receipts_test.go`: `254b69f2e0b7f172e899e7fa92fef55013a60e3e7dc86b760d43e1d8d20cc6e1`
- `/workspace/scratch/anv-security-publication-matrix-review-zv3eyk8t/review-matrix-isolated-tests.log`: `abd54afdd36777dee7aa578bfbc75ae65740cd4ef26d2df2c1f54dbaf6bd1e0a`
