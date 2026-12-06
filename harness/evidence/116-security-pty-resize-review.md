# 116 independent bounded PTY resize review

Reviewed baseline `368bbc980e492435c0c37469d608316c9caacc25` plus four uncommitted Go-file changes, copied before testing to `/workspace/scratch/anv-security-116-resize-cnkln1rf`. Shared product files were read only. No Docker daemon, network, privilege, real credentials or inherited owner terminal was used. Reviewer controls signal only their own freshly spawned child. This addendum does not change the source-pinned 114 review or attest the native acceptance runs.

## Result

No confirmed defect was found in this bounded resize delta. The helper uses the exact `*os.Process` returned by a successful `Cmd.Start`, never a reconstructed/raw PID or process group. It creates one ticker/goroutine per admitted PTY coding exec, with a 250 ms cadence and no input/terminal-content reads. Failed Start installs no helper. Non-PTY execution remains on the existing Run path.

The PTY wrapper calls Wait exactly once and defers the helper's stop-and-join within that same lexical wrapper. Thus helper completion precedes termios restoration, context/status handling, freeze/export and cleanup. The returned stop closure uses sync.Once plus a joined channel, supporting concurrent/repeated calls. Cancellation still belongs to the original CommandContext; no new cancellation, process adoption or cleanup authority is added. The helper does not extend the context deadline.

The reviewed Go1.27.4 Linux implementation of Process.Signal/Wait uses a stable pidfd where available; its ordinary Linux PID fallback marks the process done before reaping and serializes active signals with sigMu after waitid(WNOWAIT). The actual product retains the original Process object and has one Wait caller, which is the relevant ownership pattern. Signal after Wait returns ErrProcessDone. This review did not force PID reuse or prove behavior on a kernel that cannot provide ordinary Linux waitid semantics; known WSL markers and non-Linux PTY paths retain their existing refusal. No raw PID signaling was introduced.

Signal errors are ignored as best-effort resize refresh, rather than interpreted as completion. That does not supply resize evidence. Existing terminal-restoration failure, nonzero-client, context, freezer/export and exact-cleanup error handling still suppresses the PTY result; GuestExitStatus remains unverified. Backend, CLI dispatch, selected-file validation, environment, sandbox args and trusted execution are unchanged by this four-file delta.

## Isolated checks actually executed

Offline Go1.27.4 linux/amd64, `-race -count=1`, ANV_* inherited variables removed, GOPROXY/GOSUMDB off, GOTOOLCHAIN local, GOENV/GOWORK off, CGO_ENABLED1:

- `go test -race -count=1 -v ./internal/guard -run '^Test(SecurityResizeOwnedProcessStop|WorkPTYNativeTerminalCustody)$'`: PASS, 14.137 s. The existing real generated-PTY cases pass, including the delayed receiver that ignores SIGWINCH for600 ms before installing its listener, then requires an actual refresh. Parent-side exact-termios comparison remains active. Initial reviewer controls also exercised actual own-child delivery, eight simultaneous idempotent stop callers, normal exit and cancellation after joining.
- Refined reviewer control, `go test -race -count=1 -v ./internal/guard -run '^TestSecurityResizeOwnedProcessStop$'`: PASS, 3.231 s. The cancellation variant cancels and waits while the refresh helper is still live, then concurrently stops/joins it, matching the product order more closely. Both variants require an independently observed child readiness and received-signal marker; completed Process signaling must return ErrProcessDone; a helper started against that completed handle must also stop safely. The stop/join assertion has a one-second test bound and the child has a five-second outer context.

The initial and refined reviewer source variants, uncached logs and standard-library source hashes are preserved in `/workspace/scratch/anv-security-116-pty-resize-review-368bbc9.evidence.json`. Shared scoped source hashes were rechecked after all tests and were unchanged.

## Limits and remaining actual requirements

This proves local helper lifecycle controls, not delivery of changed terminal dimensions through the real Docker CLI and daemon. The reported initial native resize failures remain failures; only an actual corrected-source rerun may qualify resize. No actual Docker process was created here. No other OS/architecture, WSL2/VM, online agent, Podman Work/recovery or full-product gate is certified.

During this review the parent reported Docker29.4.2 returning a nonzero client result with a detach error after a live guest. Preserving refusal/no patch is correct. Stderr text must not become an allowlist or session receipt. If documented as abort/no-export, that observed behavior does not establish successful detach export; the latter remains unsupported pending a separate qualified contract. This is advice based on the parent's reported fact, not independent runtime observation.

## Exact reviewed source hashes

| File | SHA256 |
| --- | --- |
| `internal/guard/work.go` | `7c5001bd6979252d12ab00369245d2d48469fc8d3fde79fa5b4a8427ec4b363a` |
| `internal/guard/work_terminal_linux.go` | `57f18402a612d7c95b4d0ce488c9eef6df93c9ad9946bbf41c51cd6a9aa87166` |
| `internal/guard/work_terminal_linux_test.go` | `ee8cc631320bc32c5bd8122583341f08ab5d488480a2c2efd84dbb1fb78e8383` |
| `internal/guard/work_terminal_other.go` | `67f14c51e184124ac084ea46c8e9b6af879c65f6fb318e13f3336987c39dbf00` |
| `internal/guard/backend.go` | `5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030` |
| `cmd/anv/main.go` | `6bc8af3a9fe46e7f0f3f354eeb9d419c01b5244a62fb06d2e426a2cdb1d8da87` |
| `docs/design/WORKSPACE_PTY.md` | `8696b4a71218f660971cbd769fe10df5325c3b4f6eb0b18ae799d8a29a31e5bc` |
| `go.mod` | `31bd3e16d70bb4a60e2a3bfb02a5deb4f67a85dad12525be43be619c9ccec7ff` |
