# Explicit interactive coding workspace

The mandatory full product contract still requires every native OS/architecture,
WSL2, Docker/Podman VM path, real online agent and package gate. This increment
adds an explicit PTY mode to the existing admitted Linux Docker workspace; it
does not admit Podman, Windows/macOS/WSL2 backends or online sessions. Their gates
remain required and blocked. Root implements; independent agents review only.

## User behavior

Add `work-pty` and `project-work-pty` with the existing positional arguments.
The latter still verifies the signed owner projection and the same supplied
public authority. Both accept the existing optional `--runtime-state` prefix.
Existing `work` and `project-work` streaming behavior stays unchanged.

PTY mode requires blocking stdin/stdout on the same foreground owner terminal.
A pipe, regular file,
arbitrary reader, missing terminal or unsupported host refuses before any Docker
resource allocation. A fixed immutable image and absolute program argv remain
mandatory. The operator may run an interactive shell or terminal application,
edit selected files and run subprocesses, then exit to receive the ordinary
validated manual-review patch. New/deleted/binary paths remain unsupported in
this increment. The UI must say so.

This is an explicit owner-ended disposable SESSION. Normal exit or Docker's
Ctrl-P/Ctrl-Q detach ends interaction; ANV then freezes, validates and cleans the
workspace before publishing a patch. Docker client return is not a verified
guest completion receipt. The distinct WorkPTYResult has no success-looking
guest exit code: GuestExitStatus stays nil. The CLI says guest exit status is
unverified. Any nonzero PTY client result is an error with no patch, separate
from the unchanged stream mode's permitted nonzero-agent review patches.

## Terminal ownership

The supervisor receives existing `*os.File` values for owner input/output; it
never opens an agent-selected host path or terminal. Linux SyscallConn.Control
pins close-on-exec owned duplicates, checks the same native terminal identity,
foreground pgrp against getpgrp(), and terminal SID against getsid(0). It captures
the full original termios. WSL kernel signatures refuse; WSL acceptance remains
required separately. The supervisor restores through its owned reference even
if borrowed descriptors close/reuse. It restores immediately after the Docker exec
command has been fully reaped, including unsuccessful exit and cancellation,
using non-draining TCSETS. An idempotent deferred
restore covers earlier failures and ordinary panic unwind; the first error is
sticky.
Nonblocking/asynchronous terminal OFDs refuse before allocation, so a Docker CLI
File.Fd call cannot silently clear an owner's nonblocking status.
Restore failure makes Work fail and suppresses its patch result. No unsupported
device/host fallback is permitted. Hard killing every supervisor cannot promise
terminal restoration; ordinary SIGINT/SIGTERM/context cancellation is tested.

The existing Docker CLI handles PTY allocation, raw input and resize while its
foreground `exec --interactive --tty` runs. Guest stdout/stderr share the guest
terminal; Docker CLI diagnostics keep their normal stderr path. Host terminal
settings remain the responsibility of the outer supervisor, because cancellation
may kill the Docker CLI before its own restore defer runs. No raw-mode helper,
TTY mount, host device, socket mount or privileged container is introduced.

## Isolation and output

Use the exact existing unprivileged guest UID/GID, read-only root, no capabilities,
NNP/seccomp, private namespaces, offline network, CPU/memory/PID/tmpfs budgets,
clean environment and generated private workspace volume. The keeper container
and input archive still use their current non-TTY operations. Coding exec adds
`--tty` and explicitly names the default detach keys. No vault
value, retained dotenv original, owner key or project environment reaches it.

Keep current context/exit-code checks, effective freezer verification, selected
archive framing/path/link/size validation, retained snapshot revalidation,
exclusive patch creation and exact existing Docker cleanup/journal behavior.
Restore the host terminal before freeze/export or owner-facing status output.
PTY errors return no patch; a permitted nonzero agent status in the separate
stream mode may still export its review patch. Never weaken a freezer check for local
rootless Docker. Unsupported host/backend paths keep their current refusal.

## Acceptance required before claiming usable PTY mode

- Portable CLI dispatch/help and non-terminal refusal before resource allocation;
  six native core suites still run, with unsupported OS terminal paths refusing.
- Actual Linux kernel PTY tests for exact original state restoration, idempotence,
  state changes by a child, cancellation and closed-descriptor restore failure.
- Real hosted Docker positive: guest stdin/stdout are TTYs, a fixed interactive
  prompt accepts synthetic input, terminal size is observed/resized, a subprocess
  edits/tests selected source, and a correct manual patch is exported. Originals
  and owner-only synthetic secrets remain unchanged outside the sandbox.
- Real negative/termination controls: plain-pipe invocation refuses before a
  labelled resource appears; guest SIGINT stays usable; external cancellation
  restores the exact host terminal, emits no patch and cleans exact resources;
  rejected link/oversized output still refuses in PTY mode. Actual detach must
  show a still-live guest before ending, no guest-success claim, validated frozen
  export, exact cleanup and restoration. Pipe refusal uses independent allocation
  observations with a live positive control, not only an empty resource sample.
- Existing Docker stream/migration/trusted/isolation/recovery checks, native core
  and vulnerability checks remain required. Exact source, commands, bytes and
  independent review findings are recorded. Full product gate stays blocked.

No real PTY acceptance has executed for this increment yet.
