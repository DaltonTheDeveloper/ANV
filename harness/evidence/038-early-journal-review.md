# ANV workspace journal early primitive review

2026-12-02. Requested baseline7c84236. This is an EARLY PRIMITIVE report;
recovery/CLI implementation is still in progress and final files are awaited.
No production edits, commits, pushes, network or daemon execution by reviewer.
Tests use isolated synthetic owner-state fixtures and an isolated child process.

## Current outcome

No concrete destructive/data-retention/parser bug was established in the tested
primitive snapshot. An early durability concern was raised: a new empty lease
must be explicitly flushed before publishing durable intent, particularly since
Windows has no portable owner-accessible directory fsync. The tested snapshot
now calls lease.Sync plus SyncDirectory before intent creation. This is a
portability/durability tightening, not a reproduced power-loss failure.

The snapshot uses private create-only files, bounded canonical intent, fixed
Docker endpoint/backend, engine-ID hash, image/token and native root/lease
identity bindings. It stores no source, argv, values or auth. It refuses unknown,
duplicate/noncanonical/oversized intent and invalid CID state. A state marker
prevents implicitly adopting an existing private vault or arbitrary directory.
Root identity is rechecked; lease replacement and state copying cannot silently
move cleanup authority to a newly created file/root.

Unix flock and Windows LockFileEx are process/file-handle lifetime mechanisms.
The lease must stay held through container AND volume cleanup. Current in-progress
WorkWithState registers journal.close before resource cleanup defers, which gives
that desired order. Only Linux semantics were executed by this reviewer.

## Actual primitive tests

Pinned scratch copy of the three Go files listed below at baseline7c84236;
Linux x86_64, UID1000, Go1.27.4 linux/amd64. Tests used
GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off GOWORK=off
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off.

```sh
/workspace/scratch/toolchain/go/bin/go test -race -count=1 -v \
  ./internal/guard -run '^TestReviewJournal'
```

Exit0. Roundtrip and create-only intent/CID checks pass; active leases refuse.
Unknown/duplicate/trailing/oversized intent, bad CID, public lease and hard-linked
intent refuse. Named-root replacement, copied-root and replaced-lease cases
refuse. An actual separate test process holds the lease and excludes the parent;
after both normal exit and forced process death, parent reacquisition succeeds.
These tests invoke no Docker runtime or network and prove no container isolation.

Evidence: /workspace/scratch/anv-work-journal-review-5v7koxg8/early-primitives.log,
early-source-sha256.json, and repo/internal/guard/review_journal_test.go.
Exact early snapshot hashes (not yet final recovery source):

```text
4739f27b528ac924eeea754c88f1637c240d4282db1d28299909468e68e300c5  internal/guard/journal.go
7c46ff6a4eff7bc9b7f5c3c5f15c20646b5e91ccc1bae22d37e1c9ddceec496e  internal/guard/journal_lock_unix.go
1bf2862b962607f8f0d59eb7ed773d286ab81aab56e7a5bd96b84ca3f3cbcbb4  internal/guard/journal_lock_windows.go
```

## Pending final review and native limits

Final recovery, WorkWithState and CLI wiring/tests have not been accepted by this
report. Engine matching must precede every destructive phase; only exact
label/name/image/known-CID and owned tmpfs volume may be reconciled, with absence
established separately from transport errors. No prune, backend switch or code
resume. Replay of completion must recheck actual absence rather than trust a
.done marker alone.

Unknown create outcome with no durable/observable CID, and volume-create success
before volume identity was recorded, may remain explicitly unresolved. Current
in-progress recovery is conservative on those paths; document exact owner
reconciliation instructions rather than claim exhaustive crash recovery.

Actual native Windows/macOS lease/contention/death tests and ACL/path checks are
required; static LockFileEx inspection and passing Linux tests cannot attest
those platforms. Windows file write-through/flush is not POSIX directory fsync or
power-loss proof. Full native/runtime/VM/online completion remains outside scope.
