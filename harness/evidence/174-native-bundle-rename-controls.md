# 174: qualify native pinned-directory behavior in bundle tests

Pulled before editing, read working instructions/handoff/report/gate and updated
the mandatory completion contract first. Same branch/draft PR #2. Full product
BLOCKED/all 80 aggregate gates pending; goal ACTIVE. No merge or publication.

## Actual results

Both source76b650 Windows AMD64/ARM64 original Go logs pass aligned default-stream
query, private/stat/read-only publication, binary-copy/original retention and
source/entry/manifest ADS refusal controls. The deliberately misaligned query
refuses errno998 while the same-handle aligned query succeeds on each target.
This reproduces the misaligned-call mechanism; it does not reveal the original
pre-fix pointer address. Both runs fail only the bundle revalidation fixture's
replacement/root-alias rename attempts. Their original rename errno was not
printed. Full native drivers stop before packaged CLI cases; these logs do not
qualify the complete bundle workflow or a full native gate.

[Original logs and index](174-173-windows-observation.json) bind source76b650 and
actual checkoute3b5012 to the same complete Git tree, with both job IDs, bounded
four-member ZIP inventory, exact byte lengths, SHA256 and full EOF checks. This
is inspection of original native reports, not independent native execution.

## Change

Only `internal/nativeapp/bundle_test.go` changes executable test logic. A failed
live rename is acceptable only on Windows and only for native errno32 sharing
violation. It must leave the same directory identity, a currently valid bundle
and no retained path. The test closes its own bundle handles, requires the
closed bundle to refuse, and requires the identical rename to succeed. It then
requires replacement/alias Open refusal and retained executable bytes. A native
platform permitting the live rename still must reject the changed held bundle.
Every mutation case also verifies the source executable remains unchanged.

This is no skip, broad ignored error or product fallback. No production source,
admission/attribute/ADS/dependency predicate, cleanup authority, secret path or
platform requirement changes. The strict errno prerequisite itself still needs
fresh actual Windows proof; a different native error fails the test.

## Verification and next target

Bounded independent review finds no blocker. It is a fixture review, not native
execution or final product certification; exact source/report hashes are retained.

Local focused race passes all six mutation cases (2.616s), with actual live
renames on Linux. Full race passes nativeapp4.526s; other compiled packages are
cached. Vet exits0. Windows AMD64/ARM64 test binaries cross-compile and are not
executed here. Python implementation is unchanged; the mandatory completion
checker and its controls are rerun for metadata. Original check output and the
bounded independent review are linked below. Fresh native acceptance is pending.

[Focused](174-focused.txt) · [race](174-race.txt) · [vet](174-vet.txt) ·
[bounded review](174-backend-review.md) · [artifact hashes](174-review-artifacts.json).

Next: require refreshed Windows pinned-root/quiescent-rename controls and the
packaged app-stage/app-check positives, tamper/refusal/restored cases across all
six native targets. Then continue common Docker/Podman native/VM/WSL2 owner flow,
recovery/cancellation and explicit online policy/separate limited-agent auth.
Native app approval/launch/credentials remain unsupported. Full faults/attack
matrix, final packages/reproducibility/review remain required. Runner/account
choices are deferred by the owner; no full-product ETA is claimed.
