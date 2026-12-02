# Early security design review: explicit Docker PTY sessions

Baseline `6de2114f8e24047d6dceb4a434ed22b2445dfab8`. Read-only design review of WORKSPACE_PTY.md against current Docker Work/backend/CLI/projection/stage policy. Incorporates the parent's explicit follow-up decisions to pin owned terminal duplicates and use owner-ended SESSION semantics with unverified guest exit status. No implementation, shared edits, delegation, terminal ioctl/input access, Docker/daemon mutation, credentials, network, commit or push. New synthetic probe work was outside this review. No PTY acceptance has been run here.

There is no blocking objection to the explicit session increment if the requirements below are met. It preserves a frozen selected-file snapshot boundary; it must not claim a verified guest-completion receipt or expand trusted execution/Podman/platform support. Draft hazards concerning borrowed descriptors, output geometry and detach semantics are addressed by the agreed design amendments, subject to implementation/native review.

## Terminal ownership and exact restoration

- Validate actual *os.File terminal inputs, supported host, intended output terminal and context before any resource allocation. Pipes, regular files, arbitrary reader/writer substitutes, background/mismatched sessions and unsupported profiles refuse; no automatic streaming/device fallback. Use SyscallConn.Control to duplicate the known owner stdin/stdout with CLOEXEC and inspect them, without File.Fd silently changing a borrowed nonblocking open-file description. Use the owned duplicates for stable coding IO/restore; do not open an agent-selected terminal/path or close the borrowed original.
- Require the intended same native TTY association and actual foreground/session relationship. Compare terminal session ID to getsid(0), not os.Getpid(); shell-launched jobs are generally not session leaders. Compare terminal foreground pgrp to getpgrp(), not assuming pgrp==pid. A plausible character device/TCGETS alone is not exclusive foreground ownership. Same TTY aliases may need native TTY identity rather than filename spelling. Handle/refuse later ownership change without signalling an ambient process group or forcing another job's terminal state.
- Capture full native termios through the pinned descriptor. Avoid later File.Fd on a duplicate that shares an open-file description if it could change borrowed status flags. Keep the lease's lifetime serialized/exclusive; no competing owner stdin consumer or cached fd integer that can be closed/reused for another terminal.
- Restore immediately **after the Docker CLI is completely reaped**, before context/exit handling, freeze/export, owner status or a successful Work return. Restoring on a cancellation notification before the child stops can race with a late child raw-mode change. CommandContext may SIGKILL Docker CLI and bypass its own restoration; the outer retained descriptor must still restore exact original termios.
- Use a non-draining immediate restore so cancellation cannot wait indefinitely for output drain. Do not flush/discard unrelated owner input as an undocumented side effect. An idempotent deferred restore covers setup/call-thread unwind; record/retain the first restoration/close error and suppress a patch even if a later best-effort retry succeeds. Close owned duplicates exactly once and do not issue ioctls against a reused integer after closure. No negative status may fall back to a different terminal.
- Restoration failure must become guard failure with an unusable result before any patch creation. Existing security cleanup failures also suppress the CLI patch through Work's returned error; preserve that deferred-error behavior. Signal cancellation must still run exact bounded resource cleanup with the same selected backend/journal. Hard-killing the supervisor/host cannot promise restoration; resource recovery does not reconstruct lost terminal state.

Exact-state claims should mean native termios fields. They do not include terminal-emulator escape modes, display contents or every fatal-process outcome. No extra raw-mode helper, privileged device or host-terminal mount is needed.

## Explicit session semantics

The agreed contract is owner exit or Docker detach ends **interaction**, then verified freeze/export/cleanup. A detached CLI can return0 while the guest remains alive; therefore no invented agent-exit0/completed-task claim is permitted. Mark guest exit status unverified for PTY results/UI. Capture PTY/session mode before project command normalization so a signed project session cannot silently become the old stream path or lose its semantics. Preserve old stream status handling separately.

This semantics is compatible with the current selected snapshot boundary: freeze all guest processes, validate selected bytes and export for manual review even if interaction ended before guest completion. Guest code can be partially edited; no execution-success claim accompanies that patch. Test both ordinary exit and Ctrl-P/Ctrl-Q detach plus EOF explicitly. Cancel, restore, freeze, export, ownership/journal or cleanup error still returns no patch. Docker/client status>=125, signal death or protocol failure must not masquerade as owner-ended success. The full online-agent completion/PTY/profile requirements remain pending.

Paused-container cleanup may briefly resume existing processes before exact force removal under the retained offline policy, as in the current path. A session-ended patch is not a no-further-action barrier or global task/FD/memory erasure claim. Preserve that limitation and do not add compensating host actions.

## Signal, resize and output requirements

The Docker CLI may manage raw input and guest resize, but this must be qualified for the pinned actual CLI. Current Work accepts arbitrary io.Writer output, while resize may depend on the CLI's stdout terminal; requiring only terminal stdin is insufficient for a blanket resize claim. The agreed owned same-TTY stdin/stdout arrangement must be enforced, or redirected-output limitations must be explicit and tested. Stderr retains the intended normal diagnostic path; guest PTY output is merged as terminal output.

Host NotifyContext currently handles Interrupt/SIGTERM/SIGHUP. A raw Ctrl-C byte normally reaches the guest TTY rather than the host signal handler; external SIGINT to ANV is cancellation. Test those separately. Do not claim transparent arbitrary signal forwarding. No kill of an unowned/ambient process group is justified. Window tests need real owner TIOCSWINSZ/SIGWINCH behavior and independently observed guest size, not a mocked resize or initial default dimensions. If TERM behavior needs a fixed guest default, qualify the actual CLI behavior; do not inherit arbitrary owner/project environment for convenience.

## Preserved sandbox/projection/patch boundary

The only guest operation change is the intended coding exec --tty. Keeper creation, source tar copy and selected archive export stay non-TTY. Keep exact UID/GID65534, RO root, no capabilities, NNP/seccomp, private namespaces, offline network, resources and generated private memory volume. Runtime-created guest PTY is not permission for a host /dev/tty bind, added Docker devices/sockets, privileged mode, writable root or host execution. No new environment, Docker config, project credentials, owner vault/key, original dotenv or host source path enters the guest.

Retain immutable image/absolute argv validation; use argv arrays after the existing Docker argument boundary, never a host-shell string wrapper. New CLI commands may run an approved shell inside the existing guest. They do not grant a PTY to the secret-bearing Trusted path or change Docker V1 signing/backend rules. Podman/source/auth/backend admission remains disabled.

project-work-pty must retain the exact supplied public authority and LoadProjected signature verification, followed by baseline reload/revalidation before patch creation. The public authority stays host-only. --runtime-state must route only to the four intended work commands, while --key-file/trusted prefixes remain closed and cannot consume owner input for a PTY agent. Do not silently downgrade signed project mode while normalizing positional args.

Keep effective freezer refusal, exact physical TAR/path/link/size checks, create-only patch output and exact cleanup/journal behavior. Selected existing text files are the only supported export set. New/deleted/binary files remain unsupported and must be clear before an owner chooses the session; PTY interaction is not full-tree patch support. A Linux GOOS predicate alone does not distinguish native Linux from WSL2; unsupported/unverified platform labels and any enforced refusal must not be confused. All native/VM/WSL2/online/package gates remain mandatory.

## Acceptance needed before support claims

1. Portable CLI/dispatch tests: work/project work PTY aliases, minimum arity, state prefix, key-prefix refusal and projection public-key/signature preservation. Real pipe/regular/fake input and mismatched/background/output terminal refuse before allocation. An empty final Docker listing is not proof of no allocation: capture create commands/events independently, with a healthy positive showing that recorder was active.
2. Linux own-kernel PTYs, never the reviewer's inherited terminal: full termios roundtrip, child raw-state changes, caller closure/reuse of borrowed handles versus stable owned duplicates, idempotent close, context cancellation and closed-owned-handle restore failure. Assert first restore error stays fatal and original/foreign descriptors are not confused. Cover normal shell-job SID/pgrp and background mismatch. These are native TTY controls, not Docker isolation evidence.
3. Actual hosted native Linux Docker: guest stdin/stdout are TTYs, fixed prompt accepts synthetic input, correct size changes are independently observed, guest Ctrl-C stays usable, a subprocess edits/tests selected synthetic source and a validated patch is produced after restored termios. Owner originals and owner-only synthetic secrets remain unchanged/inaccessible; retain positive secret controls. Verify full actual container policy and no host terminal/device/socket/source mounts or inherited project environment.
4. Actual owner detach: prove guest was still live at detach, CLI interaction ended without an invented completion claim, selected bytes freeze under the ordinary full policy and exact cleanup succeeds; original termios restored. Test ordinary exit/EOF and permitted nonzero session ending distinctly. Actual external cancellation must restore exact termios after killing/reaping CLI, return no patch and remove only owned resources. Closed restore descriptor/freeze failure/link/oversize output must also produce no patch.
5. Re-run existing real Docker stream/migration/trusted/isolation/recovery paths and all six native core/build checks. No local rootless/freezer failure may be weakened to make PTY pass. Record exact source, platform/CLI/engine versions, commands, identities/bytes and independent findings. Test-only/mocked PTYs and cross-builds do not stand in for native service/profile results.

## Exact reviewed baseline/draft hashes

Baseline source bytes are preserved in `/workspace/scratch/anv-security-pty-design-review-s1d8f602`. Working draft snapshot SHA-256: `28fb58b9de11547fea61e11efa4dae9f451507aa44f7bc300fed8c622162127d`; copy `WORKSPACE_PTY-draft.md`. The accepted descriptor/session amendments above include the parent's follow-up design messages even if the copied draft still uses older completion wording. Future implementation is not covered by this design review.

| File | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `internal/guard/work.go` | `e45c36fb72f1224f6cd058f01322c5296397eb807d49ad36c4326e99a3fcf0e6` |
| `internal/guard/backend.go` | `5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030` |
| `internal/guard/guard.go` | `285ba6fdceed52fc3aec8a7da1f7b3119e9c30146930a5dd2a4101ae853d2aa4` |
| `cmd/anv/main.go` | `e75ca43d294dee20d54d0a905286bfda9f0554534d9222c1597fcd2259a49bfe` |
| `internal/vault/projection.go` | `d28e8b86d57fc2d4ed856281994ea5438e5c5398efa13931e0320410e667d68c` |
| `internal/stage/stage.go` | `933f221fed9fc2c7560d946cb7fbdecd40d048f40cd07ec44cfac6124015dbf4` |
| `go.mod` | `31bd3e16d70bb4a60e2a3bfb02a5deb4f67a85dad12525be43be619c9ccec7ff` |
