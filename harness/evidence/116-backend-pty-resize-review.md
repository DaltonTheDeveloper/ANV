# Bounded PTY resize/integration fix review

Final result: no additional confirmed defect remains in the reviewed helper/harness changes. The initial query-flood finding is corrected without increasing the nominal five-second resize deadline. Local native helper/lifecycle and synthetic harness controls pass. Corrected Docker PTY behavior, runtime-state PTY use and the remaining actual cases still require source-matched hosted reruns; no incomplete attempt is requalified here.

Baseline `368bbc980e492435c0c37469d608316c9caacc25`; isolated copy `/workspace/scratch/anv-backend-pty-resize-ncex1v86`. Scope includes the four changed Go files, two changed harness files and related unchanged native/probe context and updated design wording. No shared edits, daemon/provider operations, network, real project/credential inputs, commits, pushes or delegation were used. Native tests create only reviewer/test-owned child processes and PTYs. Downloaded ZIPs are read as data; no downloaded binary is executed.

## Observed failures and causal limits

Both ZIP digests in `anv-pty-368bbc9-downloads.json` match. Their reports remain qualification=false. ARM64 stops during legacy-edit resize, with21,959 old-size replies and no40x100 reply; AMD64 completes legacy-edit and stops during signed-edit resize, with29,691 old-size replies and no40x100 reply. Each child is still running at the recorded resize failure. These are observations, not proof of the installed client's internal cause.

The old harness writes another query whenever `pump(.1)` returns, which can happen immediately while output is ready. The native reports demonstrate substantial query traffic. This is avoidable load/backpressure and makes causal attribution harder. The corrected loop schedules post-resize queries250ms apart, continues pumping between them, records the count and enforces at most21 refresh queries plus the separate initial-size probe. The deadline remains monotonic+5, with the existing at-most100ms IO polling quantum; no additional timeout is introduced.

The parent's separately reported isolation run gets through both edit cases and then sees Docker29.4.2's nonzero detach diagnostic. That is a distinct client-error outcome, not another demonstrated resize failure. This review does not independently attest that separate job log. Evidence115 preserves the original failures/unrun tail. Public CLI stream/listener ordering and these observations motivate the refresh, but do not constitute causal proof about the installed binary. A successful rerun of both changes would qualify their combined bounded behavior, not identify which change alone explains a prior failure.

## Owned resize lifecycle

The ordinary stream path still calls Run unchanged. PTY mode performs one successful Start, obtains that exact owned `*os.Process`, starts a250ms ticker, performs one Wait, then executes deferred stop/join before terminal.finish, error/context interpretation, freeze/export and cleanup. Start failure creates no helper. Every Wait return joins it. Concurrent/repeated stop is safe through sync.Once and the joined channel. The helper reads no terminal/input data, accepts no PID/endpoint from user input, and signals only that owned process with SIGWINCH; it does not signal the caller's process group or a guest process.

The Go1.27.4 Process API uses pidfd signaling when available and protects its PID fallback's wait/signal lifecycle. The code uses that owned object rather than raw PID lookup/reconstruction. Expected signal errors after client exit are ignored as best-effort resize nudges, never treated as completion or custody receipts. No policy, image, socket/PATH, freezer, archive, journal or authority predicate is weakened. The non-Linux stub only supplies the method shape; unsupported terminal admission remains refused.

The native delayed-listener test demonstrates a fresh notification after an initial ignored600ms window. An independent reviewer child control also demonstrates a positive received signal, eight concurrent/repeated stops, a quiet later observation while the child remains alive, no caller signal, and ErrProcessDone from the reaped object. This establishes the local lifecycle, not Docker API geometry delivery.

## Harness integration and semantics

The projected case now passes the existing initialized runtime-state path through the actual CLI prefix. Runtime image, supervisor binary digest and Docker version are recorded. A failed session records terminal state after process reap and before fixture repair; forced supervisor kill is explicit, so fixture repair cannot masquerade as product restoration.

Detach remains strictly client-status based. Zero can only request the existing frozen/validated/manual-review snapshot with guest status unverified. Any nonzero remains refusal/no patch, irrespective of diagnostic text. Both paths require the exact cleanup exec_die; only the successful snapshot path claims ordering after the final export pause. Abort cleanup is not renamed frozen export or guest completion. No portable successful-detach or unconditional-detach-abort guarantee is asserted. The updated design correctly marks actual Docker supervisor-cancellation/restoration and corrected resize/runtime-state acceptance pending.

## Verification

- Isolated Go1.27.4, inherited ANV_* removed and `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1`: `go test -race -count=1 -v ./internal/guard -run '^Test(WorkPTYNativeTerminalCustody|ReviewerResizeStopOwnedChild)$'` passes in13.981s. The native custody group includes delayed resize; the reviewer stop/ownership control passes in2.74s. No Docker is contacted.
- Fourteen extracted harness controls pass: busy-ready and idle query pumps, early/near-deadline/late/timeout results, zero/nonzero/signal client returns, forbidden nonzero patches, required unverified-status disclosure and actual projected runtime-state dispatch. Busy continuous output produces20 refresh queries over the deadline, not tens of thousands. These are synthetic scheduling/branch tests, not latency measurements.
- Twenty-seven detach-schema/order controls pass for snapshot and abort outcomes, including invalid/null IDs, wrong actor/type, noninteger timestamps, duplicate/missing exact death and snapshot-only final-pause ordering.
- Six failure/repair controls pass on the updated source, including preservation of the original error and post-reap/pre-repair terminal facts. Python compilation and shell syntax pass.

Exact four Go source SHA-256 values:

- `internal/guard/work.go`: `7c5001bd6979252d12ab00369245d2d48469fc8d3fde79fa5b4a8427ec4b363a`
- `internal/guard/work_terminal_linux.go`: `57f18402a612d7c95b4d0ce488c9eef6df93c9ad9946bbf41c51cd6a9aa87166`
- `internal/guard/work_terminal_linux_test.go`: `ee8cc631320bc32c5bd8122583341f08ab5d488480a2c2efd84dbb1fb78e8383`
- `internal/guard/work_terminal_other.go`: `67f14c51e184124ac084ea46c8e9b6af879c65f6fb318e13f3336987c39dbf00`

Exact harness SHA-256 values:

- `harness/workspace_pty.py`: `57e8f184c4f55873ac16b0b23b22e3ca0663a5e48af3af169b83f05d42e8c477`
- `harness/workspace.sh`: `01b944a62f467f1090c394c026e80a00e555e303f0335c9929357bc750c36fc6`

All context/design, standard-library reference, control source/log and failed-artifact hashes are indexed in `anv-backend-pty-resize-hashes-368bbc9.json`. The full native/VM/WSL2/online/product contract remains required; these local checks and earlier artifacts do not qualify the changed source's Docker PTY path.
