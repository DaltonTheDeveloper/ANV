# Phase 208 owner interactive helper — bounded security review

Verdict: no confirmed blocker in the frozen helper and its tests. Review covers local ordinary-owner Linux process/PTY custody, bounded input and capture, EOF/join/restoration, saved-intent checks, and observation-only receipts. Driver, wrapper, guard, SSH, and model completion are separate scopes.

Reviewed SHA256:
- harness/online_agent_interactive.py: bcc16352cd17560198060ae7d703373cbc89e01705bc53f9aee9c2c11fe9f7c3
- harness/test_online_agent_interactive.py: ad79a96b02258efb787e16c9b826383a749a931cae65ddc6db451aa0be6e8f3a

The helper reads only the bounded canonical public intent, checks its original native identity and bytes after the run, uses fresh noninheritable PTY handles and a scrubbed synthetic environment, and only signals/waits its exact Popen child. It checks full original termios and OFD flags after child exit, closes the retained slave before full EOF drain, bounds captures, and keeps failed raw captures private. No provider file or returned application is opened/executed.

An untrusted stdout marker only schedules at most two Ctrl-C bytes while raw mode is observed. Sampling raw mode and writing input are not atomic; a concurrent restore can instead cancel the exact owned session. This grants no completion evidence. “joined-restored” is a local lifecycle outcome and can accompany nonzero CLI status. The caller must require exact status 0, independently pinned candidate bytes, canonical online/offline boundary facts, validated patch, and fresh immutable guarded retest. All five authority fields remain false. No guest exit status is inferred.

Controls: all eight authored ordinary-UID PTY cases passed. Two independent real owned-PTY contrasts passed: exact child exit 7 remains 7 despite successful lifecycle; a marker on stderr alone causes no exit input and refuses. The first combined unittest run rediscovered the imported eight-case class twice (18 executions, 10 distinct cases); the replay script now imports its fixture through a module, and its two independent cases passed separately in 0.534 s. Logs and replayable controls are retained under /workspace/scratch/anv-security-owner-pty-helper-yugvnxqf. Source snapshots match the current frozen bytes.

Limits: no actual SDK, provider, SSH, Docker, root/native backend, or model execution; no broad or historical replay. This review does not qualify interactive product workflow, cleanup/recovery, other operating systems, or any pending completion gate.
