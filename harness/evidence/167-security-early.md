# Phase167 early independent security design review

Baselinee00ef22763ea0b1e3a79cc6c3894aeaccf6df90a. Read-only architecture/current-draft review. No confirmed design blocker for a finite EINTR-only re-observation of an owned pidfd. The implementation/final tests still require a separate bounded review.

## Required semantics

The helper is shared by Linux native kernel lifetime checks and Docker changesPIDLive. Preserve every caller's native FD ownership, CLOEXEC/signal0, process identity/birth, namespace, cgroup/current gate and close lifecycle. Retry only the read-only zero-timeout poll on the SAME held descriptor, never provider allocation/start/exec/delete, signal0, fcntl, mapping or another operation. No global hook, sleep, backoff, result cache or operation deadline extension.

Reject negative or non-int32-representable descriptor values before calling the private local seam. At most8 calls total, with a new one-entry frame containing exact fd/POLLIN/zero Revents and timeout0 on every attempt. Only literal unix.EINTR permits the next attempt. Only an uninterrupted successful no-event observation can return true; nonzero/negative event counts, other errors, wrapped EINTR and exhaustion refuse. Seven interruptions then a valid eighth result may pass; eight interruptions must refuse with exactly8 calls. Interrupted contents grant nothing and must not carry into the next frame.

Pin the inconsistent-response policy explicitly: a synthetic n==0/nil paired with nonzero Revents should conservatively refuse as an event/inconsistent result, rather than silently depending on the kernel correlation of count/flags. Genuine Linux poll already correlates these fields; this is a defensive seam/contract control, not an observed kernel vulnerability. Do not turn an interruption into live/dead certainty without the fresh completed observation.

Later sampling after EINTR can improve availability without widening authority: the success remains the same point-in-time no-event observation on the retained pidfd. Process death/reuse and FD close/reuse are still handled by existing owned-descriptor/current/identity fences. A deadline, interruption or successful probe does not establish absence, action completion, handler quiescence or cleanup permission.

## Necessary controls and evidence limits

Deterministic tests: initial success; success only on8; all8EINTR; EINTR then event/error; POLLIN/HUP/ERR/NVAL and invalid counts; non-EINTR and wrapped-EINTR refusal; invalid fd with zero seam calls; poisoned previous Events/Revents/fd or retained-slice data cannot alter the new frame. Exercise the new private seam without a global mutation hook. Keep ordinary no-event semantics and caller source unchanged.

Actual native controls should create only own live-process and owned-child pidfds, observe live, terminate/join only the owned child, observe its completed pidfd event and check every descriptor close. Use an actual required Linux native CI marker; cross-compilation or another OS cannot qualify this Linux syscall. Keep existing71jobs/caps/all80gates.

Read but did not execute the parent's owned-self-only SIGURG reproducer/result:300000probes =291211live+8789poll-EINTR. It checks the old fcntl/poll/signal0 sequence on its own pidfd and joins its own signal sender. This demonstrates one interruption/false-refusal mechanism in that synthetic process. It does not diagnose the preserved historical daemon-process refusal, prove a repair on hosted/native backends or settle unrelated failures.

## Actual activity

Read AGENTS/PLANS/HANDOFF/FINAL_REPORT/contract context, baseline/current pidfdLive, existing call sites and native self-process tests; targeted git/sed/rg and the two scratch reproducer files. No tests, signal stress, process actions, provider/daemon/network/root operations, CI, product edits or delegation. Baseline and context/artifact hashes are adjacent. Full cross-platform/backend/VM/WSL2/online completion remains pending.
