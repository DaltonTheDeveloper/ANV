# 172: identify the Windows bundle-positive refusal

Pulled before edits; required handoff/report/gate/AGENTS read; mandatory contract
updated first. Same branch/draft PR #2. Full product BLOCKED/all80 pending, goal
ACTIVE. No merge/publication/account/runner decision.

Actual source65fd6ce native workflow is final: four Linux/macOS jobs pass, both
Windows architectures fail new Stage positives before packaged CLI checks, and
assembly is skipped. [Job statuses](172-171-native-jobs.json). Both original
decoded API job logs and extracted Go stdout are retained with hashes in the
[failure index](172-171-windows-failures.json). Checkoutd2be057 has the same full
Git tree as source65fd6ce. These failures do not establish their precise stage,
a native API cause, owner error, policy rejection, cleanup or absence.

Stage now wraps its existing Err with closed source/copy/sync/mode/closure labels.
Only fixed code strings enter the output. Original short-circuit predicates,
write/sync/chmod/sync/close operations and defer order remain. A text projection
in independent review reproduces the entire prior production file after removing
only the diagnostic instrumentation. No admission, dependency, privacy, attribute,
read-only, retention or capability rule changes; no retry or new recovery grant.

The new Windows primitive control requires a no-ADS same-handle source positive,
stat/size/private facts and separate0500/0400 create/write/sync/chmod/sync/close/
reopen/read-only/attributes positives. All are mandatory; original bundle and ADS
negatives remain. Fixed metadata/booleans/native errno are logged, never arbitrary
error text, paths, file bytes or stream names. The native driver requires these
controls and the common diagnostic/redaction group. No job/case/timeout removed.

[Early review](172-backend-early.md) did not establish a cause. The unrelated
syscall.Fchmod stub is not os.File.Chmod's held-handle implementation; it must not
be named as the cause. [Four-source review](172-backend-review.md) confirms
production parity and found one Low fixture issue: raw error rendering, some
unasserted facts and unchecked root close. The
[fixture follow-up](172-backend-fixture-followup.md) closes it with numeric/bool
reporting and mandatory facts/closure. Original snapshots/reports are retained.
No additional finding remains; no actual Windows qualification was performed by
these reviews.

Local Go1.27.4 full race passes: cmd2.961s/nativeapp4.344s, unchanged guard/others
cached. Vet0; all72 Python tests PASS11.742s. After the Windows-only fixture
correction, both AMD64/ARM64 test binaries cross-compile; they were not executed.
The earlier focused race also passes nativeapp4.632/cmd2.033. Ordinary completion
validation passes with80 incomplete; require-complete still exits1. Links, exact
review-source/artifact hashes and diff checks pass. [Artifact index](172-review-artifacts.json).

This is a diagnostic checkpoint awaiting actual native Windows output, not a
repair or a passing Windows bundle claim. The cause remains unknown. No native
application approval, execution or credential-delivery path is enabled. All
required platform/backend/VM/WSL2/online/package/final-review work remains; runner
and limited-account choices stay deferred by the owner.
