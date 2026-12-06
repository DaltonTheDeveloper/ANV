# Early V2 private storage design review

2026-12-02. Baseline a6851e9e1302055e8ab542f1374e993012106ee8. Read-only review of
the concrete proposal, review 069, V2/retained-custody/recovery design, existing V1
journal/private-filesystem/lease interfaces and the newly appearing draft V2
model/store/binding code. No implementation, product edits, delegation, daemon,
network, privilege or runtime/storage tests were performed. Draft source is still
being implemented; this is not its final implementation review or verification.

The revised protocol is a reasonable conservative metadata-storage foundation
provided its claims distinguish canonical receipt history from actual durable
publication and independently refreshed resource authority. It supplies no
provider calls, public CLI, source intake, Work resumption or recovery deletion
authority in this increment. All wider product/platform gates remain separate.

## 1. Namespace reservation and file custody

The original distinct-lease proposal had a cross-version creation race: scanning
TX.* followed by exclusive creation of TX.podman-v2.lease does not contend with
V1's separate TX.lease. An unchanged V1 and a V2 creator can both pass their
reservation points. The revised shared empty, private, create-only TX.lease is
the correct common contention point. The record family remains entirely distinct:
TX.podman-v2.NNN.json. Neither loader may reinterpret the other's missing intent,
fall back on version failure or treat the shared lease as backend authority.
Require an actual concurrent V1/V2 same-TX test with exactly one winning creator.

Creation must reject every preexisting family member, including orphan lease,
partial intent, poison, V1 suffix, unknown suffix, directory, symlink and case
alias; never repair or reuse the TX. The common exclusive open closes creator
races, while the complete family scan detects old/mixed sets. Detect family
membership case-insensitively, then require canonical spelling, especially on
Windows. The first inspected draft used a case-sensitive prefix scan; the later
draft now folds for detection and rejects noncanonical suffixes. That response
was read but is not yet independently tested.

Every record self-identity, sequence/name, domain and previous-file+SHA link must
be checked against the exact opened private single-link object, not a pathname
stat followed by a different open. Bind root, initialized marker and common lease
identities to the intent, and recheck named-versus-held custody. Root/lease/record
replacement, mixed/unknown/holey sets or canonical-byte mismatch refuse. Sequence
and per-file/per-transaction/root-entry bounds must be explicit; directory scans
must not read arbitrary unbounded owner history into memory.

Self-IDs detect byte-identical replacement when native identity changes. They
do not prove universal replacement detection: inode/FileID reuse, preserved-ID
snapshots/clones and valid-tail deletion are not excluded by that mechanism.
A predecessor hash chain authenticates the available prefix, not an externally
anchored highest sequence. State these limits instead of claiming tamper-proof,
rollback-proof, cross-host or backup identities. No unrestricted trusted-owner/
root tamper protection is supplied. Cleanup-only reopening is part of the safety
argument when history is incomplete, not cryptographic proof of complete history.

## 2. Canonical binding and inert records

Construct the real binding from an explicitly selected already-validated API,
never strings taken from journal contents. Pin domain/version/backend/fixed policy,
service digest, native Linux boot epoch, profile/graph identities, exact immutable
image and TX. Root/marker/lease identities are locally opened independent inputs.
Every component stored in the schema must agree; a digest parsed from disk is
not independently validated service identity or permission to select an endpoint.

Use bounded fixed typed fields and exact canonical bytes, with no raw JSON,
source, argv, environment, authentication or selected credential values. Unknown,
null, duplicate, wrong-type, noncanonical, trailing, oversized and misplaced
payload fields refuse. Candidate CID and ACK CID must have separate record kinds
and semantic states. No arbitrary suffix/path/event or generic metadata map.

The draft real binding restricts itself to native rootful Linux and checks current
API/mapping plus boot epoch before/after. The bounded lower-case canonical boot_id
read/hash is an epoch discriminator, not hardware attestation or VM clone/snapshot
proof. Non-Linux real binding refuses. Generic six-native core tests can use
synthetic structurally valid bindings, but must not certify real Podman/service/
boot authority from those values. A future caller must compare an independently
computed current binding before any provider action. No public override for test
bindings or record-derived profile selection.

## 3. Minimal state semantics

The storage model records claims and order. A future reviewed native/provider
caller must establish the corresponding fact before publishing an ACK/absence.
It cannot acquire that fact merely by calling a storage append method.

| Available valid prefix | Minimal supported meaning |
| --- | --- |
| Intent only | No creating call was authorized by this prefix. Retain; never resume allocation after loading. |
| Volume-create start without ACK | Unknown allocation. No retry, candidate promotion, absence settlement or done. |
| Volume ACK without first validated live parent custody | Unsupported unresolved window; no volume-removal authority. |
| Container-create start, including candidate-only | Unknown allocation. Candidate is terminal evidence only, never an action target or later promoted by inspection. |
| Container ACK before first live custody/start ACK | Still unsupported unresolved in this conservative first scope. Do not silently infer a mount/parent stamp. |
| Both resource ACKs plus first validated parent custody | Structurally eligible for later fresh exact-resource cleanup only. This is not source or execution authority. |
| Pending exec/pause/unpause against known CID | No command retry or Work resumption. Later exact teardown only, with actual quiescence tests. |
| Container removal pending | A later reviewed provider may reconcile exact known CID presence/absence; this differs from unknown creation. |
| Container absent | Only then consider exact volume cleanup with persistent parent custody. No live _data identity is substituted for that parent. |
| Both absent/done | Retained historical observations. Reopening still requires fresh binding/absence, never resumes Work or adopts a restarted service. |

Keep candidate-only and no-first-custody states visibly distinct from eligible
known-resource history. If a later scope permits known-CID-only cleanup before
parent custody, define it as a separate authority that cannot remove the volume
or mark the whole transaction done. The current conservative draft refuses that
scope, which is safer than implying broad crash recovery.

Loading must mechanically set cleanup-only mode; records and caller flags must
not turn a recovered object into an original live writer. The original creator
cannot reopen an existing family to regain allocation rights. Keep transaction
mutation serialized under the lease. Do not erase an unknown allocation barrier
when other known resources are removed. No provider implementation should simply
restore fields and call the current nonconvergent lifecycle remove method.

## 4. Publication, poison and the failed-sync limit

For each state-changing publication: validate current root/marker/lease/prefix;
exclusive-open final fixed name; acquire its native identity; construct canonical
record; exact bounded write; private check; file Sync; checked Close; native
platform directory-publication barrier; re-open/revalidate exact new object and
whole prior prefix; only then advance in-memory state or authorize its next call.
Resource-create start must be successfully published before sending the API call;
ACK only follows error-free response and required exact identity/custody checks.
Never rewrite, truncate, delete partial files or retry the same event into a
fresh filename to make it look committed.

Any observed custody/validation/publication/storage failure permanently poisons
the original writer, prevents ACK promotion, provider actions and done, and leaves
partial files. A private poison suffix is useful best effort. Failing storage
cannot guarantee persistence of that poison, and Sync failure can leave complete
valid ACK bytes readable after restart. Do not claim a durable failure tombstone
against every storage fault, power loss or writeback behavior.

A fresh loader can therefore find an unpoisoned valid ACK that the old process
never observed as durably published. Treat it as a structurally valid receipt
claim eligible only for freshly validated known-resource teardown; it is not
proof the prior Sync succeeded, authority to resume or permission to skip new
provider checks. This is conservative if ACK bytes are written only after genuine
validated receipt/custody. Records from before a started-but-unacknowledged
allocation remain unresolved, regardless of an immediate 404.

Separate nonwriting refusals from storage failure. Rejecting a recovered request
for new Work or declining an operation before publication due to a known budget
can block new Work while preserving already-valid cleanup capability. It should
not be called a failed durable publication. The later draft implements this
blocked-versus-poisoned distinction; it still requires final tests.

Platform durability wording must stay native. Existing Windows create uses
FILE_WRITE_THROUGH plus file flush, and SyncDirectory explicitly is not POSIX
directory fsync. Do not turn its no-op compatibility function into a six-platform
power-loss guarantee. Native process-death/lease tests are also not power-loss
or VM-storage-fault proof.

## 5. Capacity and teardown headroom

The draft bounds each record at 4096 bytes, total records at 128 and root entries
at 4096. Ordinary non-cleanup events must leave room for pending ACK plus the five
container-remove/absent, volume-remove/absent and done records. Otherwise a valid
known-resource history can fill the final slot and make both original and fresh
cleanup writers unable to finish. This was raised during review; the later draft
now reserves those five slots and counts begin+ACK cost before permitting new
non-cleanup records. This is inspected design response, not a test result.

Test the exact threshold, interrupted pending operation and final teardown through
the last allowed sequence; never wrap or overwrite. The global-root bound can
still block reading/recovery when unrelated retained transactions fill the root.
Document it as a capacity/unsupported state and require future admission logic to
avoid trapping active transactions behind that limit. Retained records cannot be
silently garbage-collected to recover capacity. Long interactive-session support
must account for event budget separately; this finite storage increment cannot
stand in for that product requirement.

## 6. Required implementation proof and remaining authority gates

Before final storage verification, test canonical fields/kinds/prefixes and every
state boundary; unsupported event payloads; candidate nonpromotion; missing
custody; normal and interrupted cleanup-only histories; mixed V1/V2/case aliases;
active lease; native replacement/hardlink/symlink/partial/holey records; replaced
root/marker/lease; full-prefix comparison; record/root capacity and teardown
reserve. Fault-inject open, short write, write error, file sync, close, directory
barrier and revalidation, including valid ACK bytes surviving failed Sync when
poison creation also fails. Confirm original state never advances/actions and
fresh load never resumes Work. Use synthetic data only and preserve fixtures.

Require actual native lease exclusion and process-death tests on all advertised
core targets; Windows/APFS semantics cannot be certified by Linux or compilation.
Real binding/native epoch tests belong to native Linux separately. Later provider
recovery requires exact Present/Absent/Unknown, persistent parent versus live data
custody, lost/late create and known-delete, in-flight exact-CID action quiescence,
repeated cleanup, changed service/boot/profile and owner foreign-resource tests
on actual Linux amd64+arm64. No cleanup-only view is itself deletion authority.

Common Work, public profile/state CLI, journal/backend integration, secret-boundary
checks, V2 recovery, VM/WSL2/rootless, PTY/online/limited-auth/full-patch/dependency/
network and full 80 completion remain separate gates. Preserve V1 Docker records,
behavior and signed Trusted approvals; no fallback, endpoint adoption, recursive
host deletion, prune, automatic storage repair or transaction reuse.

## Validation and exact source provenance

Static reads/searches only. The new draft was being written during review and no
component/native test result is claimed. The final implementation needs a fresh
isolated source snapshot, failure regressions and independent final review.
The point-in-time exact SHA256 manifest also resides at:
/workspace/scratch/anv-v2-storage-early-review-a6851e9-hashes.json.

```json
{
  "AGENTS.md": "779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795",
  "PLANS.md": "d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e",
  "docs/design/PODMAN_V2_JOURNAL.md": "e5843b096ec0fa5c75a4aa69cd5f3eb5a001c795282b402b641441a90426a740",
  "docs/design/RETAINED_CUSTODY.md": "be673f710c54064827f16e6809d61e283972b3d718b11e616857a79e2fe1a9d8",
  "docs/design/RECOVERY.md": "809549a7d86384472680d3c76308da3d3e454f4d43fef4d68e2c143d7aef98a3",
  "harness/evidence/069-early-v2-journal-review.md": "46f08fe0410700a20d01d69286e89d273b932b6e11632b88289972a757538350",
  "harness/evidence/069-reviewed-v2-proposal.md": "ff66b4bd71f30ff6936f4835920cd7fb4ac52492471c13faa541d9e8b5bc8b98",
  "internal/guard/journal.go": "0bf4c1959ad1c80f1da6e059c06b641113de5ed15eb57ce224121c5ea87e8920",
  "internal/guard/journal_lock_unix.go": "7c46ff6a4eff7bc9b7f5c3c5f15c20646b5e91ccc1bae22d37e1c9ddceec496e",
  "internal/guard/journal_lock_windows.go": "1bf2862b962607f8f0d59eb7ed773d286ab81aab56e7a5bd96b84ca3f3cbcbb4",
  "internal/securefs/identity_unix.go": "0f6f0af74781c79d2f18e64aadc19f0ee014ecd14f535b2f9f7ade540a29fdef",
  "internal/securefs/identity_windows.go": "855ec5d23e76a75b568363c7045caa126c44aca4621135c48021df1ce0e093fc",
  "internal/securefs/fs_unix.go": "d9a6f3db12b6502136a90571d7f3dbb3223a20bdf46ee1fac3ed5e2a703841f3",
  "internal/securefs/fs_windows.go": "5ed142877f0d4966fa44520610b957c6dd35d5684c0cfae760ac41d8fd91c337",
  "internal/guard/podman_journal_model.go": "d671ff530fb007846fb8682e770c895dffa565c3ad5f7493a7e131fdc3d3e2c9",
  "internal/guard/podman_journal_store.go": "71d3009991fb1a6071c86dbf519359f326ad462d4026bfaed7704663b6b7d1a3",
  "internal/guard/podman_journal_binding.go": "fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa",
  "internal/guard/podman_journal_binding_linux.go": "1ef5d81ce93d98a0744889bf2ffdbf9709bfe79e7cb76fc4240d57e03757add0",
  "internal/guard/podman_journal_binding_other.go": "2746f27d844bc998edf5e28499a747b4e730b9a533bf4e75e7f89a5515f4d2d0"
}
```
