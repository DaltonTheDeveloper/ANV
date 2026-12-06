# Phase194 online PTY core: bounded independent security review

Verdict: no confirmed unresolved blocker in the final thirteen frozen sources. This is source review plus isolated protocol/kernel primitives, not actual Docker/online interactive qualification. Snapshot, replay controls, compatibility checks and commands: `/workspace/scratch/anv-security-pty-core-j2p2hcq_`. All final source hashes matched before copying and after tests; shared product files were not edited.

## Authority and composition

The distinct protocol binds nonce, worker/boot/binary/config, image, policy, complete public request digest and bounded geometry. The client checks exact same-connection Ready before EnterRaw, and requires successful raw entry before its lazy credential callback. Public request and separate auth writes follow those checks; no SSH PTY request or finite-profile reinterpretation is introduced. The server sends Ready only after the existing finite source-free image/policy capability and exact cleanup. That is explicitly not interactive/model proof.

Only fixed interactive argv and signed public selection reach the existing guard. The new private interactive flag must match PTY exactly; finite defaults remain false. The complete guard work.go file matches baseline849 after one exact-once predicate normalization, and the finite serveAgentUsing function is byte-identical. Online intent uses a distinct PTY kind without keyboard/auth/output data or V1 recovery authority. No image/backend/network/mount/resource fallback was added.

Live data/control/result frame domains, sequences, sizes, byte totals and changed-resize budgets are closed. Guest bytes remain framed data; the client uses continuous cross-frame literal-token holdback before the separately reviewed ANSI Session.Write. The owner detach pair aborts rather than granting a guest-exit claim. A non-authoritative ending signal stops input/resize; genuine input EOF, joined pumps, final result/EOF, SSH status and current binding are all required before CompletedPTY. Its Docker guest status stays nil. Backpressure beyond the new3s ending join limit closes/refuses and joins rather than releasing a detached pump. Native Session.Read/Write must themselves honor cancellation; their platform implementations are separate scopes.

## Private child and lifecycle corrections

The fixed root Linux child has a newly owned controlling slave, sanitized fixed environment and separate init/result channels. Root/native checks and ctty/session/foreground checks precede secret use. FD3/4 require distinct pipe direction/type and exact EOF; FD3/4/5 receive CLOEXEC before downstream exec. FD5 binds the original parent through a held native pidfd and native parent identity. Public files/argv, selected auth, immutable worker/config/policy and final candidate bindings remain checked; no secret enters argv/environment/ctty or result/journal.

Three pre-freeze lifecycle corrections are preserved in the review history:

- The author identified that default CommandContext SIGKILL would skip original cleanup defers. Final code starts with an atomic caller-owned pidfd and signals only that identity. SIGTERM allows existing guard cleanup; a new60s supervisor grace then exact SIGKILL/join remains failure. This does not extend provider/guard cleanup budgets or grant cancellation/cleanup/result authority.
- Review observed that an early init-write failure could wait for the child before closing the writer that the child needed to observe EOF. The shared once-close now runs before cancellation TERM and deferred join, without pointer reassignment races; the ctty master remains held through child cleanup.
- Review observed that merely checking parent pidfd before/after Work did not observe parent death through the long session. A joined native pidfd poll watcher now cancels the guard context on parent terminal/error and is stopped/joined before its descriptor closes. This is cleanup opportunity, not a retirement/barrier/recovery proof.

The exact child, result reader, control stream and output stream are joined before descriptor retirement/result authority. Secret frames are separate and cleared on refusal. Parent/child cancellation, forced termination, unknown result/EOF, current/close/cleanup failures cannot yield usable Files. No broad/PID-group signal or numeric-PID fallback is introduced.

## Executed controls

Cached/offline copied-source tests:

- `go test -race ./internal/remotework -run '^TestRemoteAgentPTY' -count=1`: PASS5.849s. Synthetic same-host GoSSH duplex/order/refusal/token-split/status/EOF/detach/backpressure controls, real owned local PTY/session/resize/EOF, independent framing-pipe cancellation, exact own-child pidfd graceful/forced wait and parent-lifetime polling primitives.
- `go test -race ./internal/guard -run '^TestOnlinePTYClosedMode' -count=1`: PASS1.021s, closed fixed intent and canceled preflight/no-result only.
- Independent `TestSecurityPTYRawAndAuthCancellationSendNoRequestOrAuth`: PASS-race1.082s. A synthetic peer sends exact Ready, then raw-entry failure or credential-callback cancellation causes zero subsequent public/auth bytes, no completion and clearing of the callback-owned canceled token. No real auth/account is involved.

No actual guarded Docker worker, OpenSSH deployment, root/backend/network-policy mutation, provider/model, original credential or historical evidence replay was executed. Loopback GoSSH and own child syscalls do not attest remote hardware, native macOS/Windows, VM/WSL2 or real online Codex behavior. Native supported cancellation/cleanup, private-child FD and interactive image acceptance remain mandatory; the separate account prerequisite and all full-product gates remain open. Frontend Finish/current/patch and common/native terminal/ANSI composition are documented in separate source reviews, not inferred from these protocol tests.
