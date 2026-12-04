# Phase167 final bounded independent security review

Baseline `e00ef22763ea0b1e3a79cc6c3894aeaccf6df90a`, dirty three-source increment. No unresolved confirmed security blocker in the reviewed final code. The only finding is a corrected Low regression-oracle gap; the production attempt bound was already8. Actual final-source hosted/native backend qualification remains pending.

## Finding and remediation

**F1 — Low, attempt-bound oracle mirrored the implementation constant (fixed).** Initial exhaustion expectations used pidfdPollAttempts. Changing only that production constant8→9 still passed the deterministic product test (isolated actual unit run,0.007s), so the test did not enforce the advertised eight-call contract independently. Final test expects literal8 for exhaustion, as it already did for last-attempt-live. The same isolated nine-attempt mutation now fails. Initial test bytes/hash and acceptance log, final rejected-mutation log and source restoration are preserved. No current production unbounded retry or nine-call behavior was found.

## Helper and caller boundary

pidfdLive delegates only to the private local pidfdLiveUsing(fd,unix.Poll). Negative/non-int32-representable fd or nil poll refuses before dispatch. It does not exclude representable0–2 by itself; Docker's existing higher-level >=3 rule remains unchanged. Every attempt constructs a new one-entry fd/POLLIN/zero-Revents frame and calls timeout0. Any nonzero Revents refuses immediately, including interrupted or inconsistent results. Only literal unix.EINTR with no returned events repeats. Only an uninterrupted nil-error/n0/no-events result accepts. Other errors (including wrapped EINTR), event/count failures and eight-call exhaustion refuse. There is no sleep/backoff, cached success, global hook or arbitrary caller selector.

The change reobserves the same still-owned descriptor after interruption; it does not retry fcntl/signal0, identity/mapping, provider allocation/start/exec/delete or cleanup. It cannot establish process absence, handler quiescence, completed actions or a recovery grant. All existing retained ownership, CLOEXEC/signal0, birth/proc/cgroup/namespace/current checks and operation deadlines remain. Strict nonzero-Revents handling additionally refuses inconsistent event responses that the former n-only predicate could not classify defensively.

Exact source normalization replaces only the pidfdLive/helper/constant region and recovers the entire baseline kernel_linux.go. All other tracked internal sources, higher callers and structural pins are unchanged. The native driver changes only by requiring the two exact new PASS markers inside its existing Linux branch; all preceding/following tests,71jobs and bounds remain.

## Actual independent controls

Copied Go source to scratch before testing. Ran `GOTOOLCHAIN=local GOPROXY=off /workspace/scratch/toolchain/go/bin/go test -count=1 -run '^(TestPIDFDPollInterruptedMeasurementBounds|TestPIDFDLiveAndTerminatedOwnedProcess|TestSecurity167)' -v ./internal/guard`: **4 groups PASS,0.010s**. Two are product groups and two independent controls. No provider/root/network/CI or broad unchanged suite was invoked.

The deterministic product group covers normal success, last eighth success after7interruptions, eight-interruption refusal, direct/wrapped/non-interruption errors, events before/after interruption, inconsistent nil/n0 event flags, negative completed result, invalid descriptors/nil seam and retained old-frame poisoning. Independent controls assert eight attempts without reading the production constant; valid representable descriptors0/1/2/37/MaxInt32 through the fake seam; invalid ranges with zero calls; POLLIN/HUP/ERR/NVAL/PRI/negative flags even paired with EINTR or contradictory n0; wrapped errno refusal; and fresh backing/frame fd/events after poisoning the previous frame. Fake descriptor tests perform no native operation on stdio or arbitrary process descriptors.

The actual owned-child product control runs only this compiled test binary with its closed helper mode and private owned pipes. Genuine ready output precedes PidfdOpen on the still-live child. It retains that exact pidfd through normal synthetic stdin EOF, successful exit/reap, terminal event refusal and real stdout EOF. Owned pidfd/pipe closes are checked once; kill/wait is failure-only for that owned child. This is local Linux component evidence, not Docker/Podman/VM/other-platform qualification.

Four scratch-only product mutations are rejected by the final deterministic product group: bound9, removed Revents refusal, errors.Is-based wrapped-EINTR retry, and reused result frame. These mutated paths invoke only the synthetic poll seam; no mutated native/provider probe or child test was run. Current helper and final test bytes were restored and match the manifest. `git diff --check` passes.

## Stress provenance and limits

The parent's separate owned-self SIGURG runs are mechanism context only: old300000probes report291211live/8789poll-EINTR; the extracted-helper run reports299997live/3helper-refused/11593observed-EINTR. They are separate artificial runs, not a controlled benchmark; the3refusals are retained, and their exact individual reasons are not inferred. This reviewer read the supplied source/result metadata and did not rerun signal stress. No exact historical Docker daemon-process-probe cause follows: that caller still combines FD flags, poll and signal0, and other historical failures remain unresolved.

Fresh LinuxAMD64/ARM64 native marker/actual backend acceptance at final source is pending. Windows/macOS/VM/WSL2 and all required online/product gates remain separate. No project credentials, contents, host mounts, network/auth mode or result/cleanup authority were added. Full80 cross-platform/backend/online gates and release/publication remain pending/false. No production files were edited or work delegated.
