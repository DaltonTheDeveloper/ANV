# Bounded Docker PTY fixture/integration review

Final result: the identified harness evidence/error-path issues are corrected and independently retested. No further confirmed fixture/CLI/workflow integration defect remains in the reviewed final source. Actual Docker PTY behavior, events and cleanup still require hosted native acceptance; no Docker resource or real terminal session was run locally by this reviewer.

Baseline `6de2114f8e24047d6dceb4a434ed22b2445dfab8`; final isolated copy `/workspace/scratch/anv-backend-work-pty-final-akpa07cg`. Scope: Python acceptance fixture, synthetic Linux probe, workspace shell integration/architecture selection, new workflow/native markers and CLI projected/PTY/result selection. Product terminal custody has a separate security review. Context source files are copied/hashed without claiming that independent review. No shared edits, daemon/provider mutations, privileges, network, real project/credential input, commits, pushes or delegation were used. Controls used AST-isolated logic, fake resource/process/terminal objects and reviewer-owned ordinary pipes only.

## Findings and correction provenance

The first source read showed a190-line fixture that discarded failed-session terminal/diagnostic facts, omitted an explicit initial failed qualification state, used blocking `readline` after select in the event observer, and persisted only successful pipe evidence. Root corrected these during review. The first isolated copy already captured227-line concurrent corrections (hash `7bdbd6d2c41e77d0c5ec94bdc28b9810bfbba1ea035c707a0f408459d3aaaa13`); it is not represented as an exact copy of the earlier unpreserved190-line version.

The subsequent captured correction `dd19467bcc7da4d95f89fd94d1d5d18c269305656e9780e286a6ebc8e00fd36e` still lost pipe events if an unexpected create/marker assertion failed, and `except OSError` did not catch Python `termios.error` (which inherits directly from Exception). An isolated control confirms a real termios-error class replaces the original assertion before failure evidence is stored. Initial/follow-up sources and control results are preserved. Final code catches both error classes, records pre-repair facts and the original error, guarantees attempted owned-FD/stderr closure through fixture repair failures, and makes cleanup-only failures fatal without replacing an existing body failure.

Final pipe metadata exists before the first marker with false truth/qualification state, live bounded events/control evidence, bracket indexes and partial-byte counts. Unexpected creates are recorded before refusal asserts, and marker/pipe failures persist separately. The observer uses nonblocking bounded chunk reads, incremental newline assembly, process-exit/EOF checks and an immutable5-second deadline. Control volumes enter cleanup only after the original successful create output and exact label inspection. Detach observes full CID/ExecID, correct container actor/type and positive integer timestamps; its exact guest exec_die must follow the last pause. No absent or malformed field can substitute for that exact event.

## Integration observations

The fixture gives the child direct slave stdin/stdout, creates a controlling session with `setsid`/TIOCSCTTY, and retains its own slave observer. It requires an actual raw-state change, guest terminal/architecture and merged-stderr markers, initial dimensions and a live resize, then guest Ctrl-C continuation separately from supervisor SIGTERM. It checks full captured termios before any fixture repair. Successful patches are manually applied to a separate host copy; legacy and signed original source are checked unchanged.

Eight sequential cases cover legacy edit, signed edit, live detach, external cancellation, client nonzero, raw Ctrl-D EOF, link and oversized export refusal. The detach probe deliberately loops after its marker and ignores stdin EOF. The harness records its active exact ExecID before Ctrl-P/Ctrl-Q and requires its later death after the final pause, supporting session-end semantics rather than guest completion. CLI wording explicitly says guest status unverified; WorkPTYResult exposes nil GuestExitStatus. Any PTY client nonzero is error/no patch; ordinary stream agent-status behavior remains separate. The PTY mode is selected before projection argument rewriting, and the four-command runtime-state allowlist is preserved.

The pipe case brackets refusal with two actual positive volume-create events, checks all unexpected container/volume creates in the observed interval, and supplements this with resource snapshots. Qualification stays false until all cases and source-retention checks pass. Exceptions rethrow; a partial artifact never becomes a pass. The new30-minute workflow uses distinct actual Linux amd64/arm64 runners, fail-fast false and always-upload evidence. The probe build now uses native GOHOSTARCH with an explicit amd64/arm64 allowlist; old operation/cleanup limits are not enlarged. Native-core requires both common CLI/refusal groups and real Linux custody controls.

Coverage is deliberately bounded: live runtime-state PTY sessions are not among these eight actual Docker cases (the four dispatch/projection combinations with/without state are covered by the portable CLI test). Synthetic owner-secret retention/isolation also relies on the existing workspace baseline and unchanged sandbox, rather than a new broad host-secret claim. Termios equality covers the actual captured fixture configuration; no arbitrary terminal-emulator-state guarantee follows. Full agent completion, Podman admission, other host/VM/WSL2/online and full-product gates remain pending.

## Reviewer verification

- Six isolated session controls pass: expected negative, original body failure, termios observation error, repair error, descriptor-close error and cleanup-only failure. Original failures/bytes survive; fake owned FDs/stderr close; cleanup-only error is fatal.
- Nine observer/bracket controls pass using ordinary owned pipes and fake Docker responses: fragmented JSON positive, partial line deadline, EOF/exited/wrong-type source, complete bracket, unexpected create, marker failure and an unexpectedly successful pipe invocation. Failed evidence persists and cannot set the no-allocation truth flag.
- Sixteen detach-ID/event controls pass, rejecting wrong actor/type, float/Boolean/zero timestamps, premature/duplicate/missing death, missing pause and invalid/null IDs.
- Isolated `go test -race -count=1 -v ./cmd/anv -run '^TestPTYCLISelectionAndProjection$'` with Go1.27.4, inherited ANV_* removed and offline module settings passes in1.038s. No terminal or Docker admission occurs in this test.
- Linux probe builds succeed for amd64 and arm64 (CGO0). These are compile checks only; neither probe is executed locally.
- Python compilation, `bash -n harness/workspace.sh` and static workflow runner/cap/upload checks pass.

Exact primary final source SHA-256:

- `harness/workspace_pty.py`: `ba43f6cb7c82ed0678e6e54e192fe7f281914ca5517c355b80708680e62e8a7d`
- `harness/probe/pty_linux.go`: `68b9282d5186392c6075c3e4eb9861dfd096a32044126c2ce082831476288dc6`
- `harness/workspace.sh`: `1278c47ee0ebd822d1b5b87ff5b7ec263d0948025ef391c58afcb6fbfc4dde9b`
- `.github/workflows/pty-workspace.yml`: `2e9f5eecd921204c4a70b52faaaa4b47f0917229f9b697c87e4db7b10ef4ed58`
- `cmd/anv/main.go`: `6bc8af3a9fe46e7f0f3f354eeb9d419c01b5244a62fb06d2e426a2cdb1d8da87`
- `docs/design/WORKSPACE_PTY.md`: `8696b4a71218f660971cbd769fe10df5325c3b4f6eb0b18ae799d8a29a31e5bc`

The manifest `anv-backend-work-pty-implementation-hashes-6de2114.json` preserves all captured/context sources, control sources/logs and compile results. Earlier design reports are unchanged. Actual source-matched hosted Docker PTY runs, independent evidence review and existing regressions remain required; no release/full-product gate is waived.
