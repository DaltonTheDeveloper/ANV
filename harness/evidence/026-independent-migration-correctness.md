# ANV migration correctness review and remediation verification

Review date: 2026-12-01. Reviewer: independent delegated review agent.
Baseline: `3407848e57c562cd27679f1a34a9418ffc982f55`.
After state: that commit with the four working-tree Go files identified in the
SHA-256 manifest below, copied into an isolated checkout before testing.

Scope: ordinary code correctness and data preservation in
`internal/vault/migration.go`, `lifecycle.go`, `projection.go`,
`internal/securefs/geometry.go`, `internal/stage/stage.go`, their callers and
relevant tests. Synthetic local fixtures only. Production files were read-only;
no production edits, commits, pushes, credential access or deployment were made
by this reviewer. This is not final product or platform certification.

## Findings and verified remediations

### C1 — Medium: mixed legacy and migrated state could silently lose archive retention

At baseline, `loadGeneration` treated any valid non-V3 vault as legacy without
checking for reserved migration objects. An ordinary mistaken restore of a
same-key historical V2 `vault.bin` into a migrated directory left `original.bin`
and `migration.complete` present but ignored. The equivalent replacement of
`backup.bin` in a migrated backup ignored `backup.complete`. Loading succeeded;
subsequent generation/recovery succeeded without carrying the archived original
or completion record into the new output. Existing source directories remained
intact, but successful lifecycle operations broke archive-retention expectations.

Independently reproduced both generation and backup variants on the baseline.
The fix refuses non-V3 storage whenever any of `original.bin`,
`migration.complete`, or `backup.complete` exists or cannot be conclusively
classified as absent. Clean legacy storage remains supported. The regression
also covers incomplete reserved objects, Names, Backup and Generation/recovery.
Status: verified fixed for the recorded after-state on Linux amd64.

### C2 — Low: a corrupted signing seed reported success with an unusable signature

At baseline, projection attestation accepted a 64-byte Ed25519 key when its
cached public half matched `owner.pub`. Corrupting only the seed left that check
passing. Snapshot creation reported success, while `LoadProjected` correctly
refused the resulting signature. The signing route for owner approvals had the
same key-consistency weakness. No unapproved execution or disclosure was observed;
the failure was false success and unusable output.

Independently reproduced snapshot success followed by loader refusal on the
baseline. The new shared `signingPrivate` re-derives the entire canonical key
from the seed, checks both halves and `owner.pub`, and is used by Attest and
SignPlan. The regression requires refusal before snapshot output is created and
before an approval signature is returned.
Status: verified fixed for the recorded after-state on Linux amd64.

### C3 — Low: replacing a named directory could complete migration against stale bindings

At baseline, migration pinned the source directory and rechecked the original
file through that handle, but publication reopened its parent by absolute path.
Renaming the source root to a retained name, then creating a replacement root at
the previous pathname during the publication callback, produced a successful
migration and public references in the replacement directory. The bound source
and unchanged original remained in the retained directory. This was a namespace
consistency/availability failure, not observed original-data loss.

Independently reproduced this case using disposable directories and the migration
publication callback. The fix publishes through a pinned public-parent handle
and checks both named source-root and named public-parent native identities
before and after publication, together with the original file identity/bytes.
The identity bindings use an ordered pair list, including when the two paths
coincide. The regression covers replacement of either directory and requires no
completion record and preservation of original bytes.
Status: verified fixed for the recorded after-state on Linux amd64.

## Other observations within scope

V3 loading checks the vault-to-archive ciphertext hash, distinct authenticated
archive/commit domains, canonical documents, and equality of parsed original
values to stored values. Backup and fresh generations retain the authenticated
raw archive and check completion before use. New output objects use create-only
operations. Failed migration can retain a private partial directory or public
references; the missing authenticated completion record keeps that generation
unusable. Review found no additional concrete data-preservation issue in these
paths after the three recorded fixes. This statement is bounded by the inspected
code and tests, not a claim of exhaustive race or cryptographic verification.

## Commands and evidence

Actual environment: unprivileged UID 1000, Linux x86_64, Go 1.27.4 linux/amd64.
An isolated checkout of the baseline was overlaid with the four recorded files.
The main repository remained unchanged by this reviewer. Test environment:
`GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local`.

Focused after-state command (exit 0; all three tests and both directory subtests passed):

```sh
go test -race -count=1 -v ./internal/vault \
  -run '^(TestMixedLegacyAndMigrationStateRefused|TestCorruptSigningSeedRefusedBeforeSnapshotPublication|TestMigrationNamedDirectoryReplacementCannotComplete)$'
```

Baseline confirmations were independent disposable-fixture reproductions. The
production regression suite was also run before fixes by the main agent; its
failure logs were inspected by this reviewer and agree with those reproductions:

- `/workspace/scratch/anv-migration-correctness-before.log`
- `/workspace/scratch/anv-migration-directory-before.log`

Independent after-state evidence:

- `/workspace/scratch/anv-review-after-81jjx273/after.log`
- `/workspace/scratch/anv-review-after-81jjx273/source-sha256.json`
- `/workspace/scratch/anv-review-after-81jjx273/packages.log`

The last log records the broader `go test -race -count=1 ./internal/vault
./internal/stage ./internal/securefs` run: exit 0, all three packages passed with the race detector.
The Go binary actually used was
`/workspace/scratch/toolchain/go/bin/go`.

SHA-256 of independently tested working-tree files:

```text
ad43e94839ccbbcf2fa7e23b67aa3bfa119d723f5fb514ece598cf323475ceb0  internal/vault/migration.go
a027d0afcfcdb77977fa469ff108b1f6659725b9f58abaae0924dcbde1ccf915  internal/vault/migration_test.go
92c1259f19f08bb7eec76bf18de14aad402243f3804a7b473bb3593743706585  internal/vault/projection.go
d525f10b8bb4b90fe0b2885e684d17a63adecb18b7e6a785b19557de06f2ef06  internal/vault/vault.go
```

## Remaining verification boundary

Actual native Windows/macOS and other architecture runs of these new fixes are
pending, including native rename/handle, ACL, identity and directory-durability
semantics. This review does not attest those platforms, the broader packaging
changes, online agent integrations, container/VM isolation, or completion of the
80-gate full-product contract. Re-run the focused and package commands on the
exact committed candidate in the required native matrix; attach candidate/source
identity and actual runner evidence. Keep the overall release blocked while
required product/platform gates remain incomplete.
