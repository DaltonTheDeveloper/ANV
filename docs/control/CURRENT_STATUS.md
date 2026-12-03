# ANV current progress for review

Updated 2026-12-03. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active; full release blocked. No merge or publication authorized.

New product command: `anv --runtime-state STATE --podman-profile PROFILE
work-recover IMAGE TX` exposes the existing cleanup-only normal-seal recovery.
It never reads stdin/vault keys or returns files/output/guest status. Eligibility,
original native/service/lease checks and no-prior-deletion/no-retry rules remain
unchanged. Active/unknown/cancelled work and spent seals remain ineligible.
This is experimental native-root Linux; new actual native CLI acceptance is pending.
[Usage and output-loss limits](../PODMAN_RECOVERY.md).

Actual acceptance now preserves both old internal recovery cases and adds fresh
canonical CLI active-lease refusal→original-close→success→spent refusal cases.
Four finite cancellation cases also require the CLI's exact unspent-policy
refusal after all observation leases close, then repeat strict native retention.
No active cleanup, recovery of results or broader backend admission is claimed.

Local full Go race (guard83.213s before final format fixes), final focused race,
vet0 and42Python/4.641s pass. Both16-source final independent reviews match with
no remaining confirmed finding. A Low report-chain gap and a producer empty-byte
JSON encoding issue are fixed and preserved in the evidence.

Previous source d1367c0 CI finishes60component successes/1failed required full
gate. All six actual finite owner authority cases pass; four original ZIPs,
size/hash/source/full-tree and bounded unchanged-validator inspection are retained.
Other job passes include six native CLI/core targets/assembly, Docker, baseline,
publication,20PTY and18finite jobs. No independent native replay or packaged-byte
proof is claimed for this checkpoint. Older unknown failures remain separate.

Remaining critical product work: active cancellation/unknown-outcome recovery
and common public backends; Windows/macOS VM and actual WSL2 equivalence;
portable trusted-app injection; dependency/network/limited authentication and
real online agents; six final installers/packages/reproducibility/docs/review.
All80 aggregate gates remain pending. No Linux subset satisfies completion.
Runner/account choices remain deferred by the owner; implementation continues.
No defensible full-product date or recorded cause for earlier UI policy messages
is available. Prioritize usable workflow gaps and actual failed traces; reuse
passed checks when source permits.

[157 evidence/reproduction](../../harness/evidence/157-owner-cleanup-recovery.md),
[handoff](../../HANDOFF.md), [completion contract](../../harness/COMPLETION_CONTRACT.json),
[release gate](../../RELEASE_GATE.json).
