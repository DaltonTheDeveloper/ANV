# ANV progress — start here

Updated 2026-12-03. Branch `feat/anv-v0.1-verification`, existing [draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
**Goal active; full cross-platform v0.1 release BLOCKED.** No merge or publication is authorized.

For another ChatGPT/Codex, read the [short review brief](docs/control/PROGRESS_AUDIT.md),
[handoff](HANDOFF.md), [release gate](RELEASE_GATE.json), and
[mandatory 80-gate contract](harness/COMPLETION_CONTRACT.json).

| Area | Implemented progress | Remaining requirement |
| --- | --- | --- |
| CLI and vault | Common literal dotenv, encrypted owner-private storage, inert references, retained originals, migration/rotation/backup/recovery and signed projections; scoped six-native tests recorded | Portable trusted-application injection, exhaustive faults, actual WSL2 and current full-product native acceptance |
| Coding workflow | Offline edit/test/subprocess/reviewed create/edit/delete patches; Docker and explicit experimental Podman finite/terminal paths on admitted native rootful Linux | Equivalent desktop VM/WSL2 paths, full cancellation and recovery |
| Dependencies and agents | Reviewed offline npm dependency example and saved owner work plans | Explicit online network enforcement, separate limited authentication, actual online Codex/Claude/generic agent tests |
| Release | MIT source, native candidate builds and component evidence | Final six-target packages/installers, reproducibility, attack matrix and final independent review |

Latest increment **174** corrects the bundle revalidation fixture for pinned
Windows directories. Both actual Windows AMD64/ARM64 logs now show the aligned
stream query, private/read-only publication, binary copy and ADS refusal controls
passing. The two remaining failures are fixture rename attempts; packaged CLI
cases have not run. The corrected fixture requires unchanged custody, explicit
handle closure and a successful quiescent rename on Windows, and keeps live
replacement checks where the OS allows them. [Evidence](harness/evidence/174-native-bundle-rename-controls.md).

Local full race passes (nativeapp 4.526s; other compiled packages cached); vet
exits 0. Windows test binaries cross-compile; actual refreshed Windows acceptance
is pending. Production code and all 80 required gates are unchanged. Native
application approval, execution and credential delivery remain unsupported.

Prior product **fd98cc8** finished **70 success / 1 failure across 71 jobs**;
only the mandatory incomplete-product gate fails. Both original Linux AMD64/ARM64
capability receipts pass API/ZIP/source/full-tree and strict35-record checks.
This is original receipt inspection, not independent native execution or a
full-backend/current171 qualification. No candidate/full-source/assembly payloads
were reread. [Proof](harness/evidence/171-170-capability-results.json) ·
[final job statuses](harness/evidence/171-170-jobs.json).

Phase 169 repaired stale progress entry points without changing product code. Older reports are retained in
[progress history](PROGRESS_HISTORY_168.md) and the
[audit history](docs/control/PROGRESS_AUDIT_HISTORY_168.md).

Next implementation priorities and review questions are in the
[review brief](docs/control/PROGRESS_AUDIT.md#remaining-work-in-priority-order).
No defensible full-product completion date is available. Runner/account choices
remain deferred by the owner; achievable implementation should continue.
