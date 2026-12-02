# Independent bounded Linux Docker PTY implementation review

Reviewed on 2026-12-02, baseline HEAD `6de2114f8e24047d6dceb4a434ed22b2445dfab8` plus the explicitly uncommitted PTY increment. This is a source review and isolated local Linux kernel test report, not actual Docker PTY acceptance or full product certification. Repository production files were read only; source copies, reviewer tests and reports were written only under `/workspace/scratch`. No daemon, network, privileged operation, credentials or inherited owner terminal was used. Generated PTYs belonged solely to the reviewer child processes.

## Result

No unresolved concrete product defect was confirmed in the final reviewed snapshot. The strengthened terminal-status-flag admission contract passes independent before/after controls. Actual Docker PTY session behavior, cancellation, resize, detach, freeze/export and exact resource cleanup remain native acceptance requirements, reviewed separately by the backend reviewer and not executed here. All required cross-platform/VM/WSL2/online product gates remain outside this attestation.

## Scope and source conclusions

The review covered `work_terminal_linux.go`, its non-Linux refusal stub, the narrow `work.go` changes, CLI dispatch/public-projection authority selection, and related terminal/CLI tests. Existing backend, guard policy, vault projection and stage files match their committed baseline hashes. This increment adds TTY/detach flags only to the coding exec; keeper, input archive, export, clean environment, fixed Docker endpoint, resource limits, private workspace volume and selected-file validation retain their existing paths. Trusted secret-bearing execution and Podman admission were not changed.

The terminal implementation duplicates the exact borrowed file references under `SyscallConn.Control`, marks owned descriptors CLOEXEC, validates character type, same terminal identity, foreground process group and controlling-session identity, and now refuses O_NONBLOCK/O_ASYNC before resource work. Borrowed descriptor closure/reuse cannot retarget these duplicates. Full termios restoration uses immediate TCSETS after `Cmd.Run` reaps the Docker client and before context/status checks, freeze or export. Its first failure is sticky; the early-registered terminal defer runs after resource/journal cleanup and zeros the result on any error. This ordering was reviewed statically; real Docker cancellation was not simulated as if it were native acceptance.

`WorkPTYResult.GuestExitStatus` remains nil. The CLI explicitly reports an owner-ended session with guest status unverified, including a successful client detach. A nonzero PTY client result suppresses export; stream mode retains its previous nonzero-agent patch behavior. Signed project snapshots still use the independently supplied public authority before PTY admission and again before patch creation; unsigned snapshots cannot be upgraded by the new aliases. Runtime-state routing retains all four variants; unlock-key prefixes refuse PTY commands.

Known Microsoft/WSL release markers and every non-Linux build refuse this PTY path. The release-string test is a marker check, not proof of arbitrary custom-WSL detection or qualification. No other platform or runtime was certified.

## Resolved admission observation and evidence limits

The initial source `/workspace/scratch/anv-security-work-pty-review-0wll60c3` lacked the explicit F_GETFL refusal. While review was in progress, the parent independently added it and notified this reviewer. A refined reviewer-only control requires blocking admission with CLOEXEC handles and refusal, without flag mutation, for O_NONBLOCK, O_ASYNC and both. The preserved initial source accepts all three flagged cases: the test fails with the exact `FLAGGED_TERMINAL_ADMITTED` markers (exit 1, 1.079 s). Final source refuses all three, keeps owner flags unchanged, and passes the blocking positive (exit 0, 5.128 s). This confirms the intended tightened precondition; no exclusive-discovery claim is made.

The earlier, weaker `TestSecurityPTYBorrowedStatusFlags` passed on initial source (2.035 s): emulating a client `File.Fd()` call did not reproduce flag mutation with this Go version. Go's `NewFile` treatment of an already-nonblocking descriptor explains why such a control cannot establish the proposed mutation. It is retained as historical evidence and is not reported as a reproduced vulnerability. This report assigns no invented security severity to that unobserved outcome.

## Commands and observed results

Tests ran from the final copied snapshot `/workspace/scratch/anv-security-work-pty-final-ajvgx9rn` with `/workspace/scratch/toolchain/go/bin/go` (Go 1.27.4 linux/amd64), inherited ANV_* variables removed and `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1`.

- `go test -race -count=1 -v ./internal/guard -run '^Test(WorkPTY|SecurityPTYBorrowedStatusFlags)'`: PASS, 10.253 s. Own real PTY controls exercise normal and non-session-leader foreground jobs, exact termios restore, borrowed-close/reuse, nonvacuous owned-close/sticky failure, foreign/mismatched terminal refusals and nonterminal zero results. These tests do not run Docker or establish actual client cancellation behavior.
- `go test -race -count=1 -v ./cmd/anv -run '^TestPTYCLISelectionAndProjection$'`: PASS, 1.034 s. Four legacy/project/state dispatch combinations, signed-authority preservation, unsigned refusal, no patch on terminal refusal and key-prefix refusal.
- `go test -race -count=1 -v ./internal/guard -run '^TestSecurityPTYFlagRefusalAndOwnedCLOEXEC$'`: final PASS, 5.128 s; initial expected FAIL, 1.079 s, as described above. This independent test uses only generated PTYs and explicit assertion markers.

Logs and reviewer test sources are retained in those two snapshots. The final manifest was rechecked against the shared source after testing: all listed files still matched. The complete evidence hash manifest is `/workspace/scratch/anv-security-workspace-pty-implementation-review-6de2114.evidence.json`.

## Required remaining evidence

Before advertising usable PTY support, independently observed actual Docker tests must prove terminal restoration after external cancellation/client death; guest Ctrl-C and resize behavior; live-guest detach without a false completion receipt; preallocation refusal with a positive allocation observer; strict frozen selected-file export; no patch on terminal/guard/cleanup errors; and exact retained-journal/resource cleanup. No online agent, project authentication, file creation/deletion scope, borrowed arbitrary IO, PTY on other OS/VM/WSL2, or Podman Work/recovery admission is supplied by this review. Existing mandatory completion gates must remain pending until their own evidence passes.

## Final exact source hashes

Final snapshot source manifest SHA256: `ef75f09e3b291692ef310f43495a3f41e9faba94be76ffda780a842891f71de6`.

| File | SHA256 |
| --- | --- |
| `internal/guard/work_terminal_linux.go` | `3d3173e139cb6aa6b912cb707b2c3253ce977662abba464d62bed29676353faf` |
| `internal/guard/work_terminal_other.go` | `e22d7944f124d7a13770cf115eab17d09a9e0b6bbe6b4d48891053d6566e835f` |
| `internal/guard/work.go` | `673e287c8e26b107cb43515c4e9878a398f0511f791c817e2a88ab84217cdaae` |
| `cmd/anv/main.go` | `6bc8af3a9fe46e7f0f3f354eeb9d419c01b5244a62fb06d2e426a2cdb1d8da87` |
| `internal/guard/work_terminal_linux_test.go` | `aa8417e833fc612659af9648e652ce81d2f48b5369ddf6a5d543effbf9d2a5a0` |
| `internal/guard/work_terminal_test.go` | `8d1f995d4178016bf731aa416f2bda087f0b1f19cf4443c6bdf3470be3dd0342` |
| `cmd/anv/work_pty_test.go` | `80f3d923251967eb3d76ab1d9efd4ab0e8047c351595c9ff98e82535ed70c70d` |
| `internal/guard/backend.go` | `5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030` |
| `internal/guard/guard.go` | `285ba6fdceed52fc3aec8a7da1f7b3119e9c30146930a5dd2a4101ae853d2aa4` |
| `internal/vault/projection.go` | `d28e8b86d57fc2d4ed856281994ea5438e5c5398efa13931e0320410e667d68c` |
| `internal/stage/stage.go` | `933f221fed9fc2c7560d946cb7fbdecd40d048f40cd07ec44cfac6124015dbf4` |
| `docs/design/WORKSPACE_PTY.md` | `b686b1ac95cf38df72cd9142eda2f9eeb644016d6856a1753031aed3819fc560` |
