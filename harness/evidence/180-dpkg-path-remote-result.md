# 180: restore dpkg's fixed administrative PATH; verify original two-architecture remote results

Pulled first, read handoff/final report/release gate and updated the mandatory
contract before editing. Same branch/draft PR #2. Full cross-platform release
BLOCKED/all80 aggregate gates pending; goal active. No merge/publication.

## Actual native packaging failure and narrow fix

At headc836ec7 both native Linux jobs complete core/build and cross-filesystem
steps, build two Debian packages, then the first isolated install command exits2.
Original synchronized command receipts say ldconfig and start-stop-daemon are
absent from PATH; dpkg refuses its required-program preflight. Package manager
installation is not qualified. Later root-protocol steps are skipped after this
failure; the missing root-log upload is secondary, not a root-test pass/failure.

Only the fixture's scrubbed privileged PATH now adds fixed trusted administrative
directories: `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
The absolute dpkg/sudo/env paths, fresh dedicated root/database/log, no-triggers,
closed package payload, hash/identity checks and install/query/version/purge
criteria remain. No ambient PATH, force-bad-path, skipped preflight, root install
on this workspace or guard change is introduced. This small fixture correction
does not extend the prior six-file review to new native results.

[Unprivileged no-act control](180-path-controls.json), uid1000, reproduces old
exit2 and corrected exit0 against the original AMD64 package. Status remains empty
and no installed usr directory appears. This proves the preflight correction only;
actual native AMD64/ARM64 root install/query/version/purge must rerun in CI.

## Original AMD64/ARM64 Docker remote components

Actual jobs144751663953 (ARM64) and144751664192 (AMD64) in run47246697553
are SUCCESS at PR headc836ec7. All four reviewed-workspace/remote jobs pass by
API status. [Original job snapshot](180-ci-status.json). Its checkout
is41b0f47665d13ed9cd9a5625b008b1ee3562e86d; complete tree03d7e60fc5556341ffeacf14097ffe02c26eb283
equals the head tree. Both original ZIPs pass API digest/size, bounded regular
inventory and every member EOF. The unchanged source-matched reader passes both
original reports, streams, canonical journal bytes, manual patch replay, real child
outcomes/joins and exact case/nonces. Both original native preludes/mount tables pass.

All five cases are present: wrong binding, source-free check, bad local plan,
normal public edit/create/delete/Go-test and verified guest7/manual patch. Five
guarded transactions and worker exits1/0/0/0 are reported. Same-candidate owner/
worker SHA b65d5ec12d46d032c43a2ba88afe68591e2792d25828b8154562706afe60985c
matches the exact binary in the separately generated ARM64 Debian payload.
AMD64 SHA e821349b0ffbbd26b4937b87ff135d22e5c58ee36b7a54497fc9d74045a56fa3
also matches its corresponding native Debian payload.
Both Debian pairs are byte-identical and pass exact closed archive inspection;
that does not erase their later install refusal or establish full native jobs.

[Verification](180-original-verification.json) · [original artifact pins/inventory](180-original-artifact-pins.json) ·
[original ARM64 ZIP](180-original-remote-docker-arm64.zip) ·
[original AMD64 ZIP](180-original-remote-docker-amd64.zip).
Selected original Debian command/checkpoint bytes are retained; complete Debian
ZIPs/binaries remain in Actions and local scratch, not copied into the repo.
These are original receipts, not independent native execution. Current broader
Podman/desktop VM/no-share/WSL2/PTY/online/recovery scope stays separate.

## Remaining work

Inspect the other exact-source remote results and rerun actual native packaging
after this correction. Existing root protocol and six-target checks remain
mandatory. Complete common native/VM/WSL2 admission/setup/recovery, full PTY and
cancellation, enforced online policy and separate limited real Codex/Claude/
generic auth, portable trusted application injection/faults, full attack matrix,
Homebrew/WinGet/other Linux/final six packages, reproducibility and final independent
review. No gate is waived, no Linux subset completes the product, and no full
product ETA is inferred. Owner-deferred runner/account choices remain deferred.
