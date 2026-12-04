# ANV current status

Updated2026-12-04, phase177. Goal ACTIVE; full cross-platform v0.1 BLOCKED.
All80 aggregate gates pending. Same branch/draft PR #2; no merge/publication.

New177 adds dedicated actual loopback SSH/packaged CLI/guard coding acceptance
on native Linux AMD64/ARM64 Docker and Podman. Drivers are implemented; actual
privileged results are pending. Local77 Python/race/vet/synthetic process controls
pass; bounded review fixes are recorded. [Evidence](../../harness/evidence/177-remote-guard-acceptance.md).

Source176ddbe459's six native jobs and assembly all PASS by API status. Its
payloads were not replayed here. Current177/real remote/backend/VM acceptance
cannot be inferred from those prior statuses.

Source491a7ae Linux CLI/core and root protocol steps pass; both jobs then fail
supplementary packaging because the new root log dirties the source checkout.
Only log output/read/upload moves to runner temp. Clean-source validation and
all required cases/budgets remain. [Evidence](../../harness/evidence/176-ci-clean-checkout.md).
Fresh complete packaging remains pending; root protocol controls do not qualify
real remote backend execution.

Experimental remote finite worker transport/dispatch is implemented with pinned
SSH, dedicated private transport auth, source-free capability before public file
intake and the existing guest guard/local signed-projection manual-patch pipeline.
Review-found capture, actual-running-image and cancellation/binding issues are
fixed. Local full race/vet and72 Python checks pass. Fresh native/root and actual
guarded remote end-to-end acceptance remain pending. Root/sudo is unavailable
here; mandatory Linux CI controls cover that distinct prerequisite.

Source95e5f56's six native jobs and assembly pass; six original supplement ZIPs
verify keyless app-bundle CLI proof at exact source/full tree. This is not new175
qualification, independent native execution, full source/assembly replay or native
app approval/launch/credential delivery.

VM/no-share/WSL2, remote PTY, online policies/limited real agents, complete recovery,
portable trusted-app injection/faults, full attack matrix, final packages/repro/
review remain mandatory. Runner/account choices deferred; no full-product ETA.

[Progress](../../PROGRESS.md) · [review brief](PROGRESS_AUDIT.md) ·
[usage](../REMOTE_WORKER.md) · [evidence](../../harness/evidence/175-authenticated-remote-worker.md) ·
[handoff](../../HANDOFF.md) · [gate](../../RELEASE_GATE.json) ·
[contract](../../harness/COMPLETION_CONTRACT.json).
