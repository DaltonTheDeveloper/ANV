# 150 explicit owner detach with retained refusal

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED/all80 aggregate gates
pending. Same branch/draft PR2. No merge, tag, publication, external posts or
force push. The mandatory completion contract was updated before editing.

## Implemented behavior

The explicit experimental Podman owner PTY now recognizes its fixed Ctrl-P/
Ctrl-Q sequence locally. Recognition ends owner interaction with a closed detach
refusal, no files/status/patch, and unresolved resources retained. It is not guest
completion, successful resume/detach export, a cleanup grant or server quiescence.
The main help text describes that behavior. Docker behavior is unchanged.

A single input-pump-owned prefix byte handles split and overlapping sequences.
Normal non-detaching input retains exact order/content. A lone Ctrl-P waits for
the next byte; an empty read cannot flush it. Raw bytes, including carried and
reserved bytes, count once against the existing input bound. Temporary output
is bounded by one read plus one carried byte, with no retained backing slice.

The complete chunk is checked before any potentially blocking write. A recognized
pair sets a sticky atomic detach reason then stops controls/owned IO immediately.
The current unsent chunk, including a literal prefix and following bytes, is
not flushed on abort. Pending lone prefixes are discarded on error/cancellation/
abort. The existing serialized actor still joins every IO/control/watcher before
restoration and its final closed diagnostic. Sticky detach survives output EOF,
resize failure and cancellation races and cannot become a successful result.
No terminal ACK, seal, export or cleanup follows recognized detach.

An input pump already blocked writing an earlier chunk cannot read newly queued
keys until that write returns. Detach keys are an observed local abort, not a
universal backpressure interrupt; external process-signal cancellation remains.
An already-entered control request may be unresolved. No zero-late-action,
daemon-handler join, guest retirement or automatic recovery is inferred.

## Real workflow acceptance added

Four new pty-legacy-detach/pty-signed-detach jobs cover both native architectures,
one case per fresh profile. All existing normal/authority/SIGTERM/finite/recovery
jobs remain. The native checker receives a distinct protected detach-input token,
checks the original unreaped CLI child live and acknowledges on its protected
stderr channel. Only after that ACK does the driver write exactly two raw bytes.
It sends no finish command or process signal. The unchanged bounded direct-owner
process/stderr EOF collector must join without force.

The final diagnostic must contain the actual input actor's closed detach stage
and exact retained TX. Generic EOF alone cannot pass. The149 full native-bound
pending journal/resource/original identity, strict post-Go-defer namespace/marker/
lease, actual EOF/termios, exact ineligible-recovery refusal and no patch/result
checks remain. Running/terminal guest snapshots remain observations, never ACKs.

These jobs use the separate retained_refusal_pass result. Normal qualification,
exact_fixture_cleanup, public/full-cancel/full-product flags stay false. The
private fixture/profile/service remain, with no admin teardown substitution.
Native detach acceptance is pending; no existing artifact qualifies this new
actor. Full active-cancellation cleanup remains unfinished.

## Checks and independent review

Local full Go1.27.4 race passes (guard76.304s), vet exits0,32 Python controls
pass5.214s, py_compile/diffcheck pass. Focused race12.661s precedes a final small
overlap assertion; the full run includes it. Parser tests cover every partition
of eight representative streams, empty/lone/overlapping prefixes and16,385-byte
output from a full read plus carry. Actual local PTY/in-memory HTTP tests cover
recognized detach, coincident output EOF and initial resize cancellation with
joined exact restoration. An owned-child control verifies detach waits for input
and never signals the child. Existing SIGTERM and normal positives remain.

[Backend review](150-backend-review.md) independently repeats three focused groups
in an isolated offline copy: race12.717s/exit0. These use real local owned
children/PTY and synthetic HTTP, not Podman/provider acceptance. [Security review](150-security-review.md)
normalizes the actor to baseline after reverting only the detector/latch/defer
changes; authentication, Work/cleanup/recovery and terminal ownership code stay
unchanged. Main changes only help; workflow changes only new shards. Exact11file
hashes and logs are retained. No confirmed finding remains in either bounded
scope; no reviewer installed-backend/online execution or full-product certification.
Contract/status docs are implementation-author scope.

## Actual149 results and retained old prelude failure

At b049506 all4actual SIGTERM retained-refusal jobs pass on signed/legacy AMD64/
ARM64. Each original owned child receives SIGTERM, exits1 with exact closed TX,
real EOF/restored terminal/no patch, and strict native-bound pending state after
all checker defers. All4 captured guest exec snapshots are running; that is not
a continuing-running guarantee or cleanup authority. Normal qualification and
exact cleanup remain false while retained_refusal_pass is true.

All4normal owner-CLI PTY jobs pass8cases0/7, all4authority jobs pass6plan/signer
refusals, and all22ordinary jobs pass including both full Docker reviewed-workspace
jobs. This does not explain or erase the earlier Docker custody refusal in149.
[41 final jobs](150-149-final-jobs.json) finish39success/2failure: full-product
refusal is required, and finite/recovery finishes5/6shards.

Both AMD64 finite shards and ARM64signed pass12project cases; both actual fresh-
process recoveries pass. ARM64legacy fails in the old source-free forward prelude
at command1 BEFORE integrated Work begins. Its retained prefix ends with terminal
ACK, phase running, pending empty, fixture parent deadline false; precise cause
remains unknown. It grants no finite component/whole-CI qualification. No retry,
later-absence receipt, administrative substitution or cross-run union is used.

[18 original ZIPs/API sizes/SHA256/diagnostics](150-149-native-results.json) retain
the complete current cohort. Actual PR checkout
841f3433bdee1b912778e891898bafd87b7f2e1a has exactly headb049506's full tree
c29a43d5bb5bf4b1e7247ec535afdc9aefbe5c1e. Implementation-author bounded original-data
inspection checks all4SIGTERM statuses, diagnostic/TX, real EOF/termios, pending
record envelope, strict post-exit namespace and ineligible recovery. No downloaded
executable ran; no independent native replay or packaged-byte equality claimed.
Earlier source148 all14normal/authority/finite/recovery passes remain historical,
with their original source and limits; new150 requires affected refresh.

## Reproduce and remaining work

Use the existing disposable native rootful prerequisites/pinned reviewed image
and full `.github/workflows/podman-pty.yml` matrix. Underlying new command:
`python3 harness/podman_discovery.py ARCH OUTPUT --managed-service --work-flow
--work-shard pty-legacy-detach` (or signed-detach). A green retained-refusal job
must keep normal qualification/exact cleanup false. Do not use a production host.
For local regression run the three focused Go groups named in the review, then
full race/vet/Python and all eight required workflow families.

Obtain actual detach outcomes, retain exact old prelude refusal and avoid
undirected reruns. Then finish owner EOF/unknown/restore/foreground controls and
qualified full active-cancellation/public Podman admission. Retained signal/detach
refusal alone does not complete full-product cancellation requirements.
Mandatory native/VM/WSL2 backend equivalence, portable trusted injection,
dependencies/explicit network policies, separately limited real Codex/Claude/
generic agents, six final packages/installers/repro/docs and final review remain.
Runner/account choices stay deferred; no reliable full-product ETA exists.
