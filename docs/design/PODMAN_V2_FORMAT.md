# Internal V2 metadata protocol

This implements private metadata storage and ordering only. It submits no provider
mutation, resumes no Work, and grants no public Podman/recovery/source/auth intake.
Real service binding is restricted to the independently selected rootful native
Linux API. Portable storage tests use synthetic bindings; they do not attest a
macOS/Windows/VM backend. V1 Docker intents and trusted approvals remain unchanged.

Early review074 precedes implementation acceptance. Its namespace, case-alias and
capacity feedback informs this protocol. Bounded implementation review and actual
native evidence must accompany corresponding claims.

## Qualified native locator metadata extension

The distinct `start-ack-native` event stores the original captured retirement
locator with Parent in the same private chained record. Early design review085
precedes this extension; implementation review086 records exact scope/hashes and
the fixed getter-poisoning gap. At source35e5c90, all six native metadata suites and
actual rootful Linux amd64/arm64 captured-locator storage pass twice (087/088).
No provider ordering, barrier, recovery or public Work is added.

Only this event permits the new `retirement` field. A nil pointer is omitted to
preserve the exact pre-extension bytes and field order; explicit null still fails
canonical byte equality. A native ACK requires starting/pending-start, the already
acknowledged full CID, matching independent intent binding, valid Parent and the
complete canonical locator. Candidate/closing/done/wrong-stage histories refuse.
The explicit native appender cannot run from a recovered/blocked view; the generic
appender supplies no locator and cannot synthesize the native event. Inputs,
retained state and returned snapshots own separate Nodes/Parent copies. Concurrent
mutation of supplied objects is outside the serialized ownership contract.

The old 4096-byte limit remains for every old/unknown event. Only the native ACK
has a 20480-byte envelope bound; its locator independently retains the 16384-byte
bound. The bounded reader identifies kind before applying the narrower cap. There
is no sidecar or extra ACK slot: the 128-record ceiling and five cleanup slots
remain. Publication uses the same exclusive create/write/private check/sync/close/
directory sync/full-prefix replay before success. Observed invalid custody in the
native-claim reader permanently poisons the object; a valid legacy/no-proof refusal
does not. Failed storage can still prevent durable poison.

Legacy parent-only records remain readable inert metadata. They permanently lack
native proof and cannot be promoted by appending a native ACK, recapture, loading,
tail loss or derived parent custody. `recordedRetirement` returns a copied recorded
claim only; successful parsing/publication is not proof of capture provenance,
provider order, successful original return or a no-further-action barrier. A
complete valid native claim can survive a failed append/unsynced process death;
reopening never permits Work/ACK resumption. Old readers intentionally reject the
new field/kind. There is no automatic upgrade or normalization of old files.

Six-native tests cover pinned old-byte compatibility, maximum-shaped payloads,
event-specific boundaries, copy ownership, recovered/legacy/state refusals,
publication/identity faults, reserved cleanup and process death at eight write
boundaries. The actual Linux fixture stores the unchanged original live locator,
closes/reopens private storage and uses that loaded locator for later read-only
retirement. Its earlier model prefix is explicitly retrospective/synthetic:
`provider_order_qualified=false`. It submits no new provider request and does not
qualify ordered lifecycle journaling, crash cleanup or late-action exclusion.

## Binding and native custody

The fixed domain is ANV-PODMAN-WORKSPACE-JOURNAL-2, version2/backend podman/policy
native-rootful-linux-offline-1. An independent caller supplies the current service
digest, protected profile/graph native identities, immutable image and transaction.
The real binding also hashes a strict native procfs boot_id with a domain prefix;
it is a local boot epoch, never a telemetry/device-account identifier. Binding is
rechecked around construction. Records never select an endpoint or start a service.
Reboot/new service/changed profile/epoch fails binding. Host/VM memory snapshots,
clones and restore are unqualified; local inode/boot values are not clone-proof.

An explicitly initialized private runtime-state directory and its native marker
identity are bound. The existing empty TX.lease is the shared create-only native
reservation across V1 and V2. Exactly one same-TX creator can win; sharing the
reservation token does not make either version's intent valid for the other.
The transaction lease stays locked through storage/retention decisions and is
released on process death. Its empty size and named/held native identities are
checked as metadata, without reading through a competing Windows locked handle.
A released lease says nothing about daemon outcomes.

V2 records are TX.podman-v2.NNN.json, sequence000–127. Each canonical bounded JSON
object embeds its own actual file identity, sequence/domain, prior file identity
and prior canonical-byte SHA256. Record000 additionally binds runtime root/marker/
lease identities and the independent binding. File private/single-link/no-follow
checks, exact bytes, fixed fields and the whole chain are revalidated. Same-TX
unknown/mixed/holey/poison records refuse. Family detection folds case, then rejects
noncanonical spellings so Windows aliases cannot bypass the scan. No source,
selected values, argv, environment, auth, provider raw JSON or errors are stored.

Self-IDs reject replacement when identity changes. They cannot guarantee detection
of eventual inode/FileID reuse, malicious trusted-root rewriting or a deleted
valid tail. A live writer compares its whole held byte prefix; every reopened
view is cleanup-only. New creation never adopts/reuses a retained common lease.
Native root objects are bound; an in-process path replacement refuses. A native
OS may prevent renaming a live opened root. That protection is qualified by
unchanged custody and successful same-owner rename after handles close; genuine
byte-identical copied-root identity refusal is independently required. An owner
explicitly reopening the same native directory under a new path is not a portable
backup/clone authority and never permits Work resumption.

## Durable publication and refusal

Publish with exclusive private create, exact full write, file sync/close, directory
sync and full prefix/native revalidation before advancing memory. A real provider
integration must commit started before submission and ACK only after an error-free
request-bound receipt and required independent ownership/custody checks. The
storage layer does not manufacture those facts or implement that integration.

Validation/publication/storage failure permanently poisons the original writer;
partial records are retained, with a best-effort private poison marker. Failing
storage cannot guarantee that marker persists. A complete genuine ACK may remain
after failed Sync; that is not proof Sync succeeded. A reopened valid chain still
cannot allocate or resume Work and must freshly verify service/native/provider
facts before any known-resource teardown. Poison-marker presence always refuses.
Absent/done records never replace fresh absence checks on repeated recovery.

Each legacy record is at most4096bytes (native ACK exception above), at most128records, with at most4096entries in the
shared root scan. Five final record slots are reserved for exact teardown, absence
and done. New begin/ACK pairs reserve their ACK plus those slots. A pre-write
record-budget or recovered-mode refusal stops new Work while preserving already
valid cleanup capability; this differs from a storage/validation poison. The
global shared-root bound can still block cleanup if unrelated entries fill it,
as can unavailable/full storage. No automatic record deletion/prune or guaranteed
cleanup under those failures is claimed. Use a fresh explicit state root for new
transactions before capacity is exhausted; retained records are never silently
moved/reused. Windows file-write-through/sync does not prove POSIX directory
durability or power-loss safety.

## State contract

| Prefix/event | Consequence |
| --- | --- |
| Intent | No allocation authorized by storage alone. Reopened view cannot continue Work. |
| Volume-start without ACK | Unknown allocation; no retry, cleanup or done from a later404. |
| Volume-ACK only | Metadata receipt recorded; no first-live parent custody. Cleanup remains unsupported. |
| Container-start without ACK | Unknown allocation. Optional full candidate CID grants no action authority and cannot be promoted. |
| Container-ACK | Known immutable CID; first-live custody still missing. No recovery resumption. |
| Start-begin/ACK | ACK binds native parent stamps to the independently selected profile/graph after strict live proof. Unknown first-start window remains unsupported. |
| Exec/pause/unpause begin/ACK | Serialized known-CID operation; an unknown outcome permits only separately verified known-resource teardown, never command retry. |
| Container-remove-begin/absent | Known-CID reconciliation must establish exact ownership if present, or authenticated exact absence. This provider path is not implemented here. |
| Volume-remove-begin/absent | Only after CID absence, with fresh exact volume/native-parent validation and non-force removal/absence. No host directory deletion. |
| Done | Consistent known resources absent; retained metadata only. Repeated recovery must freshly reverify absence and binding. |

Only the original in-process writer may emit allocation/execution events. Loading
permits only teardown/absence/done event kinds and cannot reconstruct lost process/
mount handles. Candidates/unknown allocations/no-first-custody states cannot reach
those transitions. All ACK/absence examples in core tests are synthetic model
facts. The actual service fixture tests a distinct metadata transaction's intent,
binding/lease/version refusals and cleanup-only reopen; it submits no resource
request for that metadata transaction and does not attest journaled provider order.

Next: integrate fixed durable gates with actual lifecycle operations, implement
typed Present/Absent/Unknown known-CID reconciliation, prove fault/crash and exact
teardown behavior, then admit a common Work loop with retained native custody.
Full VM/WSL2/PTY/network/online-agent/platform/package gates remain mandatory.
