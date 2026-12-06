# 148 bounded container DELETE response budget

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED/all80 aggregate gates
pending. Existing branch/draft PR2; no merge, publication, tag, external posts
or force push. The mandatory contract was updated before runtime edits.

## Changed behavior and reason

Only the closed `podmanContainerRemove` operation now uses its existing10second
request context to wait for response headers/body, without the separate3second
response-header timer. All other operations keep their3second header timer.
The whole request context remains10seconds, and normal Work cleanup retains its
25second context. This affects every caller of this exact fixed full-CID DELETE
operation, including internal lifecycle/recovery callers; it is not a general
user-selectable timeout or endpoint option.

Three146 signed Work failures and three147 ARM Work failures locate refusal at
container DELETE exchange, outer cleanup context active, lower HTTP transport
timeout. The lower classifier first excludes an expired request context. The
actual authenticated DELETE socket has no persistent socket read/write deadline;
its2second connect failure is normalized to the guard refusal class. Go's3second
header timer begins after request writing. This source path strongly implicates
the independent header timer; the retained diagnostic does not contain the exact
raw timeout subtype or explain why native teardown exceeded3seconds.

Waiting for genuine teardown can now consume more of the unchanged request/
cleanup allowance. That leaves less time for subsequent retirement/volume
reconciliation; expiry still retains pending records and withholds results.
Network cancellation is bounded by request context. Synchronous identity hashing
and filesystem sync are not hard-preempted by a Go context, so10/25seconds are
not guaranteed absolute wall-clock limits for every local operation. No cached
identity, skipped predicate, repeated DELETE or new action authority is added.

## Preserved security boundary

The operation still requires the exact validated full CID and fixed DELETE route
with depend=false/force=true/ignore=false/timeout=0/volumes=false. Every fresh
connection is authenticated with the original profile/boot/service/peer/tool
checks. No redirects, proxy, compression or keepalive;16KiB headers and64KiB
response bounds stay unchanged. Mandatory HTTP/JSON/postidentity checks remain.

A successful HTTP response alone is insufficient. The original singleton CID/
error-free removal receipt, one-use seal/begin/ACK, native init/domain retirement,
parent/volume identity and absence reconciliation remain mandatory. Timeout,
lost/partial reply or changed identity stays unresolved with no retry/adoption/
administrative cleanup substitution. No project secret/key/host mount/socket/
agent auth, telemetry/account/cloud dependency or Docker behavior changes.

## Local controls and independent review

Nineteen new input cases use actual net/http over an owned in-memory wire or
the unchanged Work receipt validator. The10 exchange cases cover a valid native-
shaped removal receipt delayed3.2seconds, unchanged other-operation3second
refusal, no-header and header-then-stalled-body10second request expiry, shorter
parent, cancellation after dispatch, lost ACK, truncated body, late invalid status
and late postidentity refusal. Each requires one exact method/route/dial/request
and original identity gate count. The successful postidentity receives the
original request deadline; a shorter parent is not replaced.

Eight HTTP200/JSON receipt forms prove the Work validator still accepts the
original CID with absent/null Err and rejects wrong CID, explicit Err, multiple
rows, empty/object/null responses. The pre-cancelled case dispatches nothing.
The synthetic server is stopped only after the operation independently returns,
then joined for fixture hygiene. This is not provider quiescence or cleanup proof.

Final full Go1.27.4 race passes (guard73.684s), vet exits0,32 Python controls pass
5.090s and diffcheck passes. Earlier targeted remove race passes11.048s before
the final truncated-body case; the final full run includes that case. New native
runtime acceptance is pending. These controls are synthetic, not daemon tests.

[Backend review](148-backend-review.md) and [security review](148-security-review.md)
cover the exact runtime/test files in their adjacent manifests. Security review
normalizes the entire operations file byte-for-byte to38edb6b after reverting
only this enum-specific timer exception; API/dial/Work/cleanup files match the
baseline. Backend independently repeats all3new groups in an isolated offline copy: race
passes11.052s/exit0; source/log hashes and copied log/data are retained. No
independent reviewer native/provider execution or certification.
Final contract/status docs are implementation-author scope.

## Actual147 results, kept separate from this change

At38edb6b, all4 new authority shards pass6 actual owner CLI refusals across
AMD64/ARM64: legacy/signed plan changes and signed signer changes. Genuine guest
completion/exact product cleanup precedes owner exit1; no patch or result footer.
Implementation-author offline inspection checks exact status/diagnostic, full
EOF/termios, mutation hashes, original/resource claims and complete native-bound
journal suffix against original ZIPs. It is not independent native replay or
packaged-byte equality and does not qualify the changed148 runtime.

The [37 final jobs](148-147-final-jobs.json) finish32success/5failure: all22ordinary
jobs,4/6finite/recovery,2/4normalPTY and4/4authority pass; the full-product gate
refuses. Both AMD64 finite shards pass8project cases and both real fresh-process
cleanup-only recovery shards pass. Both ARM64 finite first cases fail DELETE
transport timeout. Both legacy ownerCLI normal shards pass4cases0/7. ARM64signed
normal fails DELETE transport timeout; AMD64signed normal refuses before guest
READY without a lower closed stage. Its precise cause remains unknown and this
timer change is not claimed to repair it. Both failed PTY cases restore termios.

[Fourteen original ZIPs/API sizes/SHA256/case diagnostics](148-147-native-results.json)
are retained. ActualPRcheckout e68798d94b7e2a1904a32440d8312ad203f8733c has the full
head tree5355a5420c5ff2433431c2379a7e271950817174. No downloaded executable was run.
Passing publication/baseline jobs do not diagnose earlier failures. Unknown
older DELETE outcomes remain unresolved; no cross-run union gives full normal
or public Podman qualification.

## Reproduce and remaining work

Run `go test -race ./internal/guard -run '^TestPodmanRemove' -count=1`, then full
race/vet and the existing eight workflow families on this branch. The actual
finite/recovery and all8normal/authorityPTY jobs must remain mandatory; retain
original failed profiles/receipts and compare exact source/candidate artifacts.
Only actual revised native results can establish revised-source acceptance.

Continue distinct retained-unresolved cancel/EOF/detach/unknown/restore/foreground
controls and qualified full cancellation/public admission. Those need an owned
process handle for signals, independent live checker/terminal, exact retained
journal/resources and an explicit supervisor/profile retention policy; retained
guests are not done or cleanup. Then finish native/VM/WSL2 backend equivalence,
portable trusted injection, dependency installation/network policies, limited
real Codex/Claude/generic agents, six final packages/installers/repro/docs and
final review. Runner/account choices remain deferred. Full completion never
means the Linux subset; no reliable full-product ETA is supported.
