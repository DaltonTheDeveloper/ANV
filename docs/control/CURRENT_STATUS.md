# ANV current status

Updated2026-12-03, phase172.

## Current 172: identify the Windows bundle refusal without relaxing checks

Source65fd6ce native jobs are final: LinuxAMD64/ARM64 and macOSAMD64/ARM64 pass;
WindowsAMD64/ARM64 fail new Stage positive tests, before packaged CLI controls.
Assembly is skipped. Original decoded job logs/Go stdout and exact source/tree
are retained. The failing primitive/cause remains unknown.

Added closed source/copy/sync/mode/close stage labels, with original predicates,
operations and close order preserved. New Windows positives separately require
same-handle default-stream/stat/private facts and both0500/0400 publication/reopen
checks. Output is fixed facts/booleans/native errno only. Review found and fixed
an unrequired-fact/raw-error/root-close fixture issue; no unresolved finding.
Local full race/vet and72 Python tests pass; Windows test cross-compilation is
not native execution. Fresh actual Windows observations are pending.
[Evidence](../../harness/evidence/172-windows-bundle-diagnostics.md).

Full cross-platform release BLOCKED/all80 pending; goal ACTIVE. Native application
approval/execution/credentials remain unsupported. Same branch/draft PR #2; no
merge/publication or runner/account decision. Do not treat passing Linux/macOS
jobs as completion or speculate that the Windows failure is an owner/policy issue.

Read [review priorities](PROGRESS_AUDIT.md), [handoff](../../HANDOFF.md) and [completion contract](../../harness/COMPLETION_CONTRACT.json).
