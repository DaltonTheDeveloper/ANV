# Initial PTY attempt and later checkpoint refusal

These are failed/incomplete attempts, preserved independently of any corrected
rerun. No full-product or PTY qualification is granted.

## PTY source368bbc9

Push workflow46929966975 used actual rootful Linux Docker on AMD64
(job143635494729) and ARM64 (job143635494050). ZIP digests match GitHub metadata;
raw reports and the one exported synthetic patch are preserved losslessly in gzip.
115-initial-native-results.json records artifact IDs, exact report hashes and
completed/failed/unrun membership. AMD64 completes legacy-edit, then signed-edit
fails resize. ARM64 fails resize in legacy-edit. Across those two suites there
are one completed, two failed and thirteen unrun case instances. Both
qualification_pass values remain false. Startup, initial24x80 and input work;
after host40x100 the guest continues reporting24x80 within the unchanged5s bound.

The failure's pre-repair terminal comparison is captured while ANV is still
live, before fixture cancellation. Its false value is not a terminal-restoration
failure. Those original reports do not capture the separate post-reap/pre-repair
state. The corrected harness adds that diagnostic without replacing these bytes.

Public Docker CLI source starts streaming before listener registration, consistent
with a missed early SIGWINCH; it does not attest the installed binary's cause.
Independent review also finds an avoidable fixture flood: select returns
immediately for ready output, allowing tens of thousands of size queries during
five seconds. Root now paces queries at250ms and refreshes SIGWINCH at250ms only
to the exact owned client. The original deadline, sandbox and export checks are
unchanged. A fresh native run must establish the corrected behavior.

The separate verify isolation job143635494713 in run46929966974 completes both
legacy and signed interactive edit/test/patch cases, then fails the old successful
detach expectation. Docker29.4.2 emits `read escape sequence`; ANV reports
`PTY client session failed`. The harness had already passed its full original
termios assertion, but stops before checking final resource sets. Only its raw
job log is available here; do not invent an absent native report, patch observation
or cleanup qualification. Five later cases are unrun in this job. The implementation
correctly refuses a nonzero client result. No diagnostic string is an allowed
success receipt. Updated acceptance distinguishes client0 snapshot from nonzero
abort/no patch; successful portable detach export remains unqualified.

At368bbc9 push, six native core/build jobs and assembly, both unit/scan jobs,
contract validation, two normal backend jobs and all four publication shards pass
by job status. Full completion remains red for80 unfinished gates. Source-matched
downloaded artifact reproduction for changed production code remains separate.

## Earlier6de2114 documentation checkpoint

Push publication run46916365823 AMD64 phase job143585348101 stops after seven
completed cases at pending `cancel:unpause-ack`. The original Go output says
`matrix normal pause prelude`; the retained diagnostic is24.90s, not an exceeded
fixture deadline. The pending case refuses before injection and before a pause
POST: nine promoted records, running phase/pause pending, six dials/three POSTs.
The particular failed prelude predicate is unavailable; neither timeout nor a
transient cause is established. Exact discovery/checkpoint/profile/server/log
bytes and ZIP digest are preserved. This shard remains incomplete with the
profile retained and no usable result/export. Other runs do not rewrite it.

This later refusal does not erase source-pinned eacea81's64-case proof111–112,
and that historical proof does not qualify later production changes. Broad
provider faults/barriers/recovery/public Podman Work stay unqualified and disabled.
