# ANV current progress for review

Updated2026-12-03. Same `feat/anv-v0.1-verification`, draft PR #2.

## Current164: saved work plans; native dependency cases verified

Added `work-plan`/`work-run` for exact public reviewed-work arguments and a
separately retained SHA256. Execution re-enters the existing dispatcher with
original context/input/output; all current authority/platform/guard/cleanup
checks remain. Save is syntax only; no cached authority, credentials, recovery
or backend/network grant. [Usage](../WORK_PLANS.md). Native new-source acceptance pending.

Local full race/vet and67 Python tests pass. Both bounded independent reviews
cover ten sources. Fixed missing primary-assembly native proof and mismatched
legacy/signed native fixtures. Native six-platform CLI cases now require exact
new PASS groups/proof, and existing8 dependency sessions use saved plans. All71
jobs and time bounds remain. [Implementation/findings/checks](../../harness/evidence/164-saved-work-plans.md).

Source49b67bb's two original native dependency ZIPs verify all8 signed/legacy
AMD64/ARM64 install/cache-miss cases: actual Node22/npm10, source/image/tool/binary
binding, original native prelude, network controls, channels and exact patch
replay. This is author archive inspection; no independent native re-execution or
new164 wrapper qualification. [Original ZIP/result index](../../harness/evidence/164-163-dependency-results.json).

Final source163 CI:64success/6failure/1skipped. Windows core/CLI/full uploads pass,
but supplementary checksums still fail and assembly is skipped. The earlier
newline-only fix was incomplete: Windows Path sorting also differs. Producer now
explicitly sorts filenames and writesUTF8/LF; strict reader/full packages remain.
New small original checksum/report uploads make future failures inspectable.
Actual Windows refresh pending. Other failures: Docker reviewed daemon custody
refusal on AMD capability and ARM socket-delete; Podman AMD source-free finite
terminal/native postgate; required full gate. Component causes unknown; no
cleanup/absence/causal repair/whole-cohort pass. [Final snapshot](../../harness/evidence/164-163-final-jobs.json).

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Continue all-six/Windows assembly and saved-plan native acceptance, common
Docker/Podman/VM/WSL2, full cancellation/recovery, online network policies and
separate limited real agents, portable trusted-app/migration faults, full attack
matrix and six final packages/reproduction/review. Runner/accounts remain deferred.
Same branch/draft PR #2; no merge/publication authorized. No defensible full-product
ETA. Avoid duplicate CI and repeated unchanged proof; prioritize usable product work.

For another ChatGPT/Codex: start here, then read the linked evidence, [handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json) and [mandatory contract](../../harness/COMPLETION_CONTRACT.json). Separate implementation, exact-source component acceptance and unsupported full-product scope.
