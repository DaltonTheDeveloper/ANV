# Planned V2 journal integration (unimplemented)

Full product stays active; all80full cells remain pending. Read existing
docs/design/PODMAN_WORKSPACE.md and preserve Docker V1 exactly. This note is an
implementation proposal, not reviewed authority or actual acceptance.

Before source/auth intake, create and fsync an owner-private V2 intent and hold
its native transaction lease. Bind explicit selected Podman profile path, backend,
immutable image, transaction/root/lease identities and the full a.identity digest
(profile/provision generation, active attempt, exact socket and peer PID/birth).
Recovery must use the same independently selected profile and actual request-bound
identity; no endpoint discovery, implicit service restart/adoption or V1 downgrade.

Persist create-started records before each mutation. Keep bounded candidate CID
separate from acknowledged validated CID. Any crash/cancel/receipt/postidentity
failure before durable acknowledgement is unresolved: a later404 cannot settle a
request still capable of committing. Do not retry a create. First recovery scope
can conservatively require both durable acknowledgements; full unknown-create
reconciliation needs explicit original-operation completion, not absence guesses.

Persist exact name/label/image/CID and volume custody. Derive the private graph
path from the validated provision. A native identity of the protected named volume
parent can survive mount/unmount, unlike _data's tmpfs inode/device, which changes
with mount lifetime. Verify actual parent metadata through pinned private profile/
graph/volumes handles; do not read volume contents. Evaluate this custody rule in
independent review/native tests before choosing a record format. Keep actual
live tmpfs identity in memory for preflight/export while its handle is retained.

Common Work must retain its selected client, service identity and native kernel
process lifetime through running/frozen/unfrozen checks before intake and frozen
export after exec. Unknown/missing/changed identities always refuse. Keep Docker
V1's secret-bearing trusted plans separate; Podman workspace accepts no vault/key
or project secrets. Exec/archive and PTY are separate verified operation protocols.

Recovery obtains an exclusive private journal lease, validates exact V2 intent,
native root/lease custody and the same responsive service before any mutation.
Inspect known full CID and exact owned volume using Podman-specific schemas, not
Docker arrays/exit codes. Start no session and export no patch. Pause/unpause
cleanup may briefly resume existing isolated processes; document and test it.
Remove exact full CID with depend=false/ignore=false/volumes=false and explicitly
bounded stop policy, confirm authenticated exact absence, then independently
revalidate/remove the exact non-force volume and confirm absence. Known-CID
removal reconciliation is distinct from unresolved creates; late deletion cannot
be treated as a new resource creation. Retain all private records.

Canonical V2 event/receipt files should be create-only, bounded, exact-versioned,
private and fsynced with directory durability. Corrupt/truncated/duplicate/unknown
fields, copied/replaced roots/leases/records, active supervisor and changed service
must refuse. Use a distinct V2 completion marker only after full known-resource
absence. No source, argv, environment, auth, raw inspect or arbitrary response body
belongs in persistent journal files. Native CLI selection must require runtime
state for Podman work/check/recovery and forbid key-file/trusted/guard mixing.

Actual required proof: native Linux amd64+arm64 source-free lifecycle, common
edit/test/applicable-patch/original-retention, changed/foreign ownership, active
lease, CLI SIGKILL orphan and paused/idempotent exact recovery, service replacement/
restart refusal, unknown late create and corrupt records; preserve six-native
core/journal/private filesystem and Docker V1 regressions. This cannot complete
VM/WSL2, online, portable trusted application, PTY/full text/dependency/network,
final packaging or final independent review gates.
