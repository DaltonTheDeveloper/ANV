# 160: explicit multi-original migration; native refresh pending

2026-12-03. Existing branch `feat/anv-v0.1-verification` and draft PR #2.
Goal ACTIVE, full cross-platform release BLOCKED/all80 aggregate gates pending.
Pulled before edits; mandatory completion contract updated first. No merge,
publication, tag, force push, provider login or new runner/account choice.

## Product change

`migrate-many SOURCE_ROOT NEW_PRIVATE NEW_PUBLIC_ANV FILE FILE [FILE...]` imports
2–16 explicitly named dotenv originals into one encrypted generation. Total raw
bytes are bounded to1MiB, canonical vault to1MiB, and canonical archive to2MiB
minus1024 bytes of reserved encryption-envelope room. The existing encrypted
archive reader remains bounded to2MiB. No discovery or dotenv precedence is
inferred: duplicate names, case-insensitive collisions and even equal duplicate
values refuse before output creation. Paths must round-trip as UTF-8; unsafe
relative paths, link components, repeated file identities and Windows case-fold
path collisions refuse. The key-file geometry check includes the new command.
The existing parser requires each member to contain a binding; empty/comments-only
member files remain unsupported and are refused, even if another file has keys.

Every original is opened read-only and retained. Same source/public parent/native
identity and all original identities/bytes are checked before public publication
and again before completion. These sequential checks require trusted/quiescent
owner namespaces; held handles do NOT lock out Windows writes/deletes. No atomic
multi-file snapshot or hostile same-identity host-writer guarantee is claimed.
No source is written, renamed, removed or permission-repaired.

The authenticated original archive has a closed version2 sorted list of raw
originals and path/native identities. Legacy version1 canonical bytes and
single-original `migrate` remain compatible. Version2 must have2–16 originals,
empty/nil legacy original fields and no unknown fields. Loading does not sort,
deduplicate or repair malformed objects. The existing vault3/archive AEAD domain,
archive ciphertext hash and completion binding authenticate the new version;
old binaries reject its additional field rather than downgrade the generation.

All loads reconstruct and compare the entire strict merged map with the vault.
Shared raw clearing covers every original, including invalid/partially decoded
archives. Names/use/doctor, completion, backup, rotation, recovery and projection
consume the same authenticated generation. Rotation and recovery preserve original
OS/root/file metadata and create fresh owner authority; no implicit rebind.

Signed source projection excludes EVERY original path, native identity and exact
raw byte copy, plus existing private root and current key/signing-seed exclusions.
Only private fingerprints are retained in memory; they are not published in the
inert `.anv` references, snapshot or agent. No runtime, secret injection, mount,
network, cancellation or backend admission change accompanies this increment.
See [usage/protocol](../../docs/design/MIGRATION.md).

## Local checks and bounded independent review

New controls exercise complete encrypted migration, byte-exact BOM/CRLF/comment/
multiline originals, both lifecycle paths, all-original/all-copy projection
refusals plus safe projection positives, conflicting equal/casefold names and
validation-before-output, aggregate bound, fully reauthenticated malformed
version/list/map archives, cancellation/publication failure, second-original
mutation, UTF-8 paths and invalid/partial raw clearing. Existing single-original
tests remain required. The actual arbitrary-byte filename fixture runs on Linux;
pure malformed-archive path validation runs on every target.

The six-native driver adds actual canonical CLI migration, inert names-only
references, unchanged original identity/mtime/bytes, ciphertext-only backup,
rotation/recovery/wrong-key refusals and union exclusions across three generations.
Fresh committed-source Windows/macOS/Linux AMD64/ARM64 execution remains PENDING;
generic Linux is not WSL2 proof.

Initial focused tests exposed only synthetic read-only snapshot cleanup; owner
cleanup now restores that fixture directory's permission. No product permission
policy changed. Local full race/vet and45 Python controls pass; final logs and
source-matched review manifests are retained with this checkpoint.
The native driver requires the new portable test PASS markers (plus Linux's
actual invalid-byte filename marker); candidate assembly requires and records
the new aggregate migration flag as exactly true. Early final review found this
assembly integration gap and it is fixed. Existing native/artifact requirements
and full-product gates remain unchanged.

A local native-core driver attempt correctly refused its candidate build because
the working checkout was dirty. It stopped before the new CLI cases. That guard
was not waived, and this attempt is not successful native/candidate acceptance.
Fresh native CI must use the committed revision. Early review also corrected a
comment: Windows input handles share writes/deletes; they pin identity rather
than prevent owner mutation. UTF-8 round-trip validation and closed global merge
checks implement early review requirements. Full source-matched final reviews
are recorded separately; no broader product certification follows.
Read the [backend/core review](160-backend-review.md),
[security review](160-security-review.md) and
[original artifact/hash index](160-review-artifacts.json).

## Previous source159: actual rejected-range cleanup passes

Source `a2e0ef826060abce960e9e04c4add856170a3e0c` finishes65 jobs:62success/3failure.
All4 new signed/legacy AMD64/ARM64 cleanup shards pass,12 canonical CLI cases.
Original four feature ZIPs plus two failing prerequisite ZIPs are retained with
API size/SHA, bounded entries, actual checkout, complete work-log/hash and unchanged
strict receipt checks in [native index](160-159-native-results.json).
[Final jobs](160-159-final-jobs.json).

Actual PR checkout `0fc6fd512f70b80b93da82f25993327eabaa6071` and source have identical
FULL Git tree `7974ea7428b8163d0cd30c527889c3282df838a7`. Reports bind exact image,
native runner architecture, owner CLI hash, all12 no-result receipts/raw journal
chains and exact terminal/pause/seal/delete/done tails. Owner exit1, empty output,
no guest status/patch, original retention and resource restoration are checked.
This is author bounded archive inspection, not independent native replay or
packaged-candidate byte proof. Configured125/130/255 inputs do not independently
attest each numeric guest status, and no real signal is delivered by those cases.

Failures are both before intended finite Work/cancellation, plus the required
full-product gate:

- ARM finite-legacy-cancel: source-free lifecycle create refuses readiness version
  read, service GET HTTP-exchange transport timeout (13.99s).
- AMD CLI-signed: source-free frozen hard-alias prerequisite instead observes
  changed native process/service identity, retained process lifetime (48.18s).

Their exact causes remain unknown. No retry, deadline extension, inferred absence,
cleanup success or causal repair is claimed. All20 Podman PTY and other ordinary
jobs pass as statuses; this is not whole-cohort/full-product qualification.
Source160 changes invalidate affected freshness until its native refresh.

## Reproduce and continue

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The last command must fail while required product evidence is missing. On a
clean committed native checkout, run `python3 harness/native_core.py OS/ARCH OUT`
with native Go1.27.4, Python3, Git and the platform shell/install prerequisites
from `.github/workflows/native-core.yml`. It builds candidates only from a clean
checkout. WSL2 and desktop VM/backend/limited-account acceptance still need their
separate actual environments; no cross-build or mock substitutes for them.

Still required: explicit migration rebind and exhaustive filesystem/fault cases,
portable trusted application injection, common public Docker/Podman admission and
VM/WSL2 paths, full cancellation/unknown recovery, dependency install/network policy,
separately limited real Codex/Claude/generic authentication, full native attack
matrix, final six-platform packages/reproduction and final independent review.
Continue usable workflow work while preserving failures and the full contract.
Owner deferred runner/account choices; no reliable full-product ETA is supported.
