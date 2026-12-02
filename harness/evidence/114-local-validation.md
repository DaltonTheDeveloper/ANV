# PTY implementation local checks

Baseline6de2114; new source is under qualification, not a full release.

`make verify GO=/workspace/scratch/toolchain/go/bin/go` passes with Go1.27.4:
all race tests (guard42.837s), vet and CLI build. Focused actual Linux terminal
controls pass9.224s: foreground/session ownership including a non-session-leader
job, owned-duplicate restoration after borrowed close/reuse, sticky owned-handle
restore failure, same-terminal/no-control and nonblocking refusals. The CLI
projection/PTY-selection tests pass; an initial read-only fixture cleanup error
was corrected in test cleanup. It was not a product failure.

All18 portable Python unit groups, new Python compilation, shell syntax and
`git diff --check` pass. Every reviewed Go product/CLI/test hash matches114.
Design prose later clarifies the agreed session/descriptor contract. Earlier
review snapshots and limitations remain preserved without retroactive claims.

No real Docker PTY session has been executed by these local checks. The local
rootless freezer limitation has no fallback. New hosted native Linux AMD64/ARM64
acceptance must prove input/resize/Ctrl-C/subprocess edit-test/manual patch,
live detach/no guest-success claim, EOF, failure/cancel/no-patch, exact termios
restoration and exact resource cleanup. Existing backend and native regressions
remain required. Historical eacea81 artifacts do not qualify changed Work/CLI
code. Full product remains BLOCKED; all80 gates pending and goal active.
