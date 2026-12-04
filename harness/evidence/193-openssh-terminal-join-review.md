# Phase193 OpenSSH terminal-child join: bounded independent review

Verdict: no confirmed unresolved blocker in the final two frozen sources. One narrow guard-coverage finding was fixed before native qualification. This is a disposable-fixture process join change, not backend retirement/recovery authority.

Initial helper/test SHA256: `6adcebd2bec40fd2884d3bb029d1dffc78cda98a0a93cc5a9d588ea0e196e132` / `6671aff210db66d65ede7e5e74e1e6ee6df13134e9914ca38a557da0ab36a063`. Final: `82a4c886f4dccc2c6b118a6f096eb2d1242182e17394b76a32761c0e53781701` / `d1c582e1283df8d9e1e4105fe6618755c73514bf50a04884b5b01ccb985c207d`. Exact original/final bytes and replay control are preserved at `/workspace/scratch/anv-security-ssh-terminal-8qn1vl_6`.

## Fixed finding

Low: the first version enforced original supervisor/subreaper scope only inside the extra-child helper. With no extra children, `close()` could bypass that stated entry requirement. Normal successful start establishes scope, so no exposed hostile-host bypass was demonstrated. An isolated synthetic-state control, stopping at a mocked listener signal, confirmed absent and foreign supervisor scope reached that action initially. The final entry guard now refuses before poll, child observation or signal; the identical control reaches neither mocked signal. The author's new explicit negative also verifies zero poll/wait/children/signal/admin calls. Original bytes and before/after results are retained.

## Final protocol assessment

The scope is established only after the native initial empty-child observation and successful subreaper installation, bound to the original supervisor PID. Close is synchronous after its own Popen callers join, with no concurrent spawns/reapers. Only observed direct children beyond the still-present original listener are considered. Each held pidfd is queried with native `waitid(P_PIDFD, WEXITED|WNOHANG|WNOWAIT)`. Live None is untouched; a matching PID/SIGCHLD terminal CLD_EXITED/KILLED/DUMPED event is required before a second nonblocking consume through the same fd, and the complete events must match. Query/parent/event/close uncertainty refuses and retains state. No PID-based production wait, arbitrary/UID/group kill, listener reap, postjoin reap or timer/PAM change is added.

After terminal joins the original child set is read again; all original listener/account/quiescence and postjoin identity/resource checks remain prerequisites. The returned join count grants nothing. The 15s quiescence and 10s exact listener join limits remain; live children cannot be converted to terminal or excluded by counters. Public diagnostics add only the fixed terminal-join stage.

## Executed scope

In the copied final source, five selected new unittest groups passed (0.010s, no skips): scope entry; exact pidfd events/live/ECHILD/mismatch/close-fault; actual unprivileged own-fork live-to-normal-exit terminal join; actual nonchild ECHILD refusal; fresh quiescence after join. The actual child tests cover the native Linux syscall boundary only: they do not exercise a real subreaper/SSH deployment, account deletion or backend cleanup. The independent synthetic before/after control never sent a real signal or performed administration.

No root, SSH daemon/network, provider, real credentials, historical artifact replay or unchanged full suite was used. The suspected adopted-zombie edge is not certified as the historical job's cause. Actual source-free OpenSSH Ready plus joined service/account/config cleanup must still pass the next native run; full-product gates remain pending.
