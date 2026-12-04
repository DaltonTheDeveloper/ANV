# Early known-CID provider recovery and durable-gate review

Baseline d7cf2806c6e4eefcc38bd13154273a5f46bc08a2. 2026-12-02. Read-only source/design
review of 069/074, current V2 model/storage/binding, lifecycle/API/kernel/parent
helpers and cached upstream Podman 4.9.3. No implementation, shared edits,
delegation, provider/daemon/network/privilege, process probe or runtime test was
performed. Only scratch reports/hashes were written. Cached source is not an
attestation of the installed distro binary or OCI runtime.

This next phase is NOT ready for 404-only recovery or reuse of current remove().
The following are concrete blockers/contracts before provider integration, not
findings about an already implemented recovery path. Current metadata/core/native
acceptance does not prove journaled provider order or deletion quiescence. V1
Docker/public Work/Trusted/recovery must remain unchanged.

## 1. What cached source establishes, and what it does not

- Start, ExecCreate, ExecStart and ExecHTTPStartAndAttach acquire the container
  lock and sync database state before starting. SQLite UpdateContainer rejects
  a missing row and marks the object invalid. Queued requests that reach this
  check after DB removal should fail. Normal exec holds the lock through actual
  start/PID registration, then unlocks while attached. Container Start likewise
  starts OCI before returning; its healthy-notify path can unlock while waiting.
- Removal is not one uninterrupted critical section. removeContainer locks and
  syncs, but stop sets Stopping, unlocks while stopping, then resyncs and expressly
  handles state changes by other actors (container_internal.go:1307–1407).
  The comment about setting Removing before removing exec sessions does not
  match the actual order: removeAllExecSessions at runtime_ctr.go:969 precedes
  assigning Removing at 975. Do not promote the comment into a safety proof.
- removeContainer accumulates cleanup, exec-session and storage errors, then
  still attempts DB removal and invalidates the container
  (runtime_ctr.go:959–1014). API absence after a lost response can therefore hide
  a cleanup error. OCI cleanup invokes delete --force, but its actual pinned
  runtime behavior and failure cases require native evidence. ExecStopContainer's
  cached final "SIGKILL" branch actually calls SIGTERM; logs alone cannot prove
  termination. Private PID namespace/init death helps, but is not a substitute
  for observed task/cgroup quiescence under the supported profile.
- ABI ContainerRm forces missing-container lookup tolerance, then calls
  RemoveStorageContainer for a missing Libpod DB object
  (pkg/domain/infra/abi/containers.go:410–433). ignore=false does NOT disable that
  external-storage fallback. Thus DELETE is not a harmless absent-object probe.
- Volume removal uses unmount(true) even with API force=false; that flag resets
  mount-count handling. Linux detachUnmount uses MNT_DETACH. The volume DB entry
  is removed before parent teardown. Lost error responses can leave API absence
  with a surviving parent, or a detached tmpfs retained by a process/FD.

Conclusion: source supports the normal lock/DB invalidation expectation, but does
NOT establish that every late in-flight action is quiescent merely because an
exact CID lookup is absent. No actual survival/race was reproduced here. Native
quiescence plus an explicit action/removal barrier contract are required; where
those cannot be established, retain unresolved state.

## 2. Minimal typed read interface

Use the same independently selected authenticated API/service/profile/boot
binding as the valid journal. No journal-selected endpoint, CLI, broad list,
external lookup or arbitrary native path.

| Read | Meaning |
| --- | --- |
| GET containers/FULL_CID/exists | Exact 204/empty is API-present; qualified 404 envelope is API-absent only. No external=true. |
| GET containers/FULL_CID/json | Exact bounded 200 object must independently match the known immutable ID and complete recovery ownership/policy. |
| GET volumes/DERIVED_TX_NAME/exists | Typed 204 or qualified 404; no substring/stderr absence heuristics. |
| GET volumes/DERIVED_TX_NAME/json | Exact owned local tmpfs schema/path/options/UID/GID/label, using the explicit provision-derived path. |
| Current service/native binding | Recheck actual authenticated request peer, active service lease, profile/tools/attempt/root/graph and boot epoch around observations/actions. |

Represent Present/Absent/Unknown explicitly. Wrong types/IDs/statuses, malformed
JSON, encoding/truncation, missing fields, unavailable/changed service and ownership
mismatch cannot default to Absent. An exists→inspect race needs another typed
observation or Unknown, not generic-error interpretation. The current readContainer
helper returns a generic error for 404 and current owned() presupposes presence;
neither is itself this recovery observation contract.

Present ownership includes exact full CID, immutable image, generated name,
transaction label, no pod/infra/service/dependencies, exact sole named mount and
approved volume/native parent. Revalidate state-neutral isolation fields while
allowing only explicitly supported running/paused/stopped/removing schemas.
Especially preserve no automatic restart/removal, disabled healthcheck, clean
profile environment, namespaces, privilege/caps and offline network before any
possible resume of existing paused code. A created-state-only validator cannot
be blindly reused for a stopped/paused orphan.

## 3. DELETE authority and convergence

**Never DELETE on Absent.** If already absent, use read-only reconciliation and
native proof. Do not send DELETE "to ensure" absence; that may invoke the external
storage path. Only Present+strictly owned can be considered for a first exact
DELETE, with fixed depend=false,force=true,ignore=false,timeout=0,volumes=false.
No name deletion, depend/pod sweep or broad cleanup.

Present-before-DELETE is necessary but not sufficient when an earlier DELETE
is still in flight: it can remove the DB object between the read and the next
DELETE's lookup, again exposing the external fallback. Transaction-lease release
on client death does not join the old daemon handler. Therefore a pending/lost
DELETE with Present cannot simply be retried. The conservative first plan is
bounded read-only waiting/reobservation, then unresolved if there is no separately
verified terminal/barrier guarantee. Resolving this generally needs a reviewed
atomic Libpod-only expected-object deletion/action-quiescence guarantee; no
weaker host/CLI/external-storage identity fallback is recommended.

| Eligible known-resource history | Conservative action |
| --- | --- |
| No deletion previously authorized; Present+owned and supported single-controller/action barrier | Persist remove-begin, then one exact DELETE and reconcile. |
| Remove pending; Absent | No DELETE. Establish the native quiescence contract below, then append absent once. |
| Remove pending; Present | Wait/read or retain unresolved unless prior request termination and safe deletion authority are independently established. |
| Any Unknown/foreign/current-binding failure | No mutation/completion. Preserve records. |
| Done loaded | Fresh absence/quiescence/binding checks only; never replay deletion or resume Work. |

A lost known-CID DELETE can converge after actual absence AND native proof because
that operation cannot allocate a replacement CID under the fixed protocol. This
is different from volume/container create-start without ACK or candidate-only:
those never gain cleanup/done authority from a later 404. Valid-prefix deletion/
rollback limits from 074 remain relevant: a chain lacking a later begin cannot be
claimed to prove complete request history against unsupported storage rollback.

## 4. Required native quiescence contract

Parent stamps alone cannot locate a removed container's processes. Before the
first supported start ACK, durably bind a validated known-CID quiescence locator:
actual full-root cgroup2 mapping/native root identity, bounded canonical relative
leaf ending in the exact libpod-CID, native leaf identity, and init PID/birth
(and namespace mapping as required). Bind it to the same boot/service/profile/
policy. Capture from actual strict live measurement, not guessed paths or a
candidate response. Old/no-locator records remain ineligible for this authority;
never synthesize a weaker locator or scan unrelated host processes/cgroups.

A fresh native helper must check the same observer/daemon PID/mount/user/cgroup
mapping before any target read. Open only the validated cgroup2 ancestry/leaf
with no-follow/native identity checks, use bounded control-file reads and match
the known CID. Quiescence requires the old init dead (or numeric PID reused,
without inspecting/signalling that unrelated process) AND the entire domain
cgroup subtree empty or demonstrably removed under unchanged mapped ancestry.
cgroup.procs empty alone is insufficient for descendants; use actual recursive
populated state. Wrong/replaced mapping, foreign/reused leaf, unreadable metadata,
unknown kernel layout or surviving task is Unknown. No raw PID kill, cgroup sweep
or new process execution is authorized by this read-only evidence.

Native emptiness is still a snapshot. It must follow a supported no-further-action
barrier and be rechecked before volume cleanup/final completion. Two empty samples
or a timed sleep are not proof that a late handler cannot act afterward. Until
the pinned implementation's active/queued/failed action behavior is actually
qualified, keep those cases unresolved. An already-absent CID with no API PID and
no durable validated locator is unsupported, not implicit process death.

## 5. Handle ownership, volume absence and resource claims

Container deletion itself can unmount storage. Before that, retire/close every
owned live tmpfs Data FD, frozen O_PATH candidate, archive body/pump, live mount
or other transaction data reference. Join owned command pumps; a crashed process
loses its FDs but not necessarily its server request. Preserve independent
read-only parent/profile/graph/volumes directory custody and separate process/
cgroup handles needed for quiescence. Do not keep a kernelSession's data handle
just to inspect after unmount. Its close currently closes its parent as well;
retain a distinct parent custody object before retiring that session.

Only after fresh CID absence/quiescence plus durable container-absent may volume
cleanup proceed. A present volume must match the recorded persistent parent and
full owned API schema while unmounted; do not require old live tmpfs identity or
substitute a fresh backing _data directory. Persist volume-remove-begin before
one non-force removal, or reconcile an already absent volume read-only.

Completion requires API volume absence AND native named-parent absence. Verify
profile/graph/volumes ancestry remains present, correctly mapped and identical
before/after checking only the final derived name. A missing ancestor, symlink,
permission/I/O error or replacement is not final-parent absence. Existing parent
current() expects presence and cannot serve as the absence helper unchanged.
API-absent but remaining/replaced parent stays unresolved; never host-rm or umount
it to make the state agree. Retain records and recheck service/boot/quiescence
before done; repeated recovery reobserves actual state.

MNT_DETACH makes these distinct claims: API/native namespace disappearance,
transaction task quiescence, closure of all controller-owned data references,
and memory erasure. Establish the first three within the supported authority;
do NOT claim global OS FD absence, RAM/swap erasure, or protection from unrelated
trusted-root handles/snapshots. Parent-only directory handles are not Data FDs.

## 6. Integrate durable gates at actual mutation boundaries

Current lifecycle create() batches volume and container allocation. Wrapping that
whole call with one journal begin/ACK would not implement ordered per-allocation
gates. Split fixed typed phases: intent→volume-start→API volume create/receipt→
volume-ack→container-start→API create/receipt→container-ack→start-begin→strict
live/retained parent+quiescence proof→start-ack. All required writes must succeed
before the next provider mutation; a candidate/error is not an ACK.

Known-CID exec/pause/unpause begin must precede all respective mutating calls;
ACK follows error-free typed result AND fresh required running/frozen custody.
An unknown outcome permits only the separately qualified teardown path. Storage/
validation poison must suppress existing automatic remove defers, not become a
best-effort unjournaled cleanup exception. Close owned local handles and retain
state instead. A pre-write budget block can still use reserved verified cleanup
capacity. Keep the same selected API and transaction lease through independent
bounded background cleanup; never silently construct a new service/client.

Only recovered cleanup event kinds may append. Reuse an existing logical remove
begin during reconciliation; do not append duplicate begins to bypass ordering
or fill the record budget. Recompute reserved teardown slots if the new proof
protocol adds records. Current metadata examples/ACK calls are inert; they do not
verify any resource fact merely by being canonical.

## 7. Required fixtures before the corresponding claims

Use one actual generated TX/CID/volume/service binding for provider-journal tests;
the existing distinct metadata-only transaction is not evidence of these gates.
Use synthetic files/probes only and record independent receipts/native facts.

- Crash original fixture process at each durable pre/post boundary: intent,
  allocation start, receipt before ACK, first-live proof before/after custody ACK,
  exec/pause/unpause begin/ACK, container removal and volume removal before/after
  reply/absence/done. Require actual lease release, exact preserved prefix and
  no patch/resume. Kill only its identified test process.
- Unknown create with no receipt/candidate, including delayed commit after a
  negative presence control: no retry, promotion, cleanup or done. Explicitly
  retain volume-ACK-only, container-ACK-only and first-start-no-custody windows.
- Real long-lived exec plus detached/subprocess children, including a synthetic
  SIGTERM-ignoring child; interrupted client/stream, paused orphan, queued/delayed
  start/exec before and after removal. Prove controlled native subtree emptiness,
  no later synthetic execution and exact cleanup. A client EOF or API 404 is not
  that proof. Distinguish observed active operations from not-yet-dispatched
  partial requests; mocks/phase simulations are not pinned-service evidence.
- Lost DELETE reply with already-absent CID, and pending DELETE still present;
  a second delete must not enter the external-storage fallback. Include the
  presence→prior-delete→new-delete race as an explicit blocker/control, not an
  assumed idempotency property. Error-after-DB-removal/quiescence-failure controls
  must refuse absent/done publication despite API absence.
- Typed read failures/foreign name,image,label,CID,mount,parent, changed epoch/
  service before/after every request, active lease and missing locator: no mutation.
  Unknown is never false/Absent. Repeated done recovery rechecks actual absence.
- Volume lost reply, API absence with existing/foreign parent, removed/replaced
  ancestry, deliberately held synthetic Data FD through lazy unmount, close/
  descriptor-reuse failures and no-controller-data-reference positive controls.
  Do not translate successful path deletion into secure-memory-erasure evidence.
- Run actual native Linux amd64+arm64 provider/crash/quiescence tests and preserve
  Docker V1/Trusted/Work regressions plus six-native metadata tests. All native
  platform/VM/WSL2, PTY/online/auth/full-patch/dependency/network gates remain
  separate; neither this review nor the current metadata checkpoint completes them.

## Evidence and unknowns

Static source reads/searches only. No runtime survival/race or provider recovery
was exercised. Actual installed-runtime behavior, deterministic pending-request
barriers, post-error cleanup/quiescence and API-absent recovery remain unqualified
until the corresponding native fixtures pass. No provider code was implemented
or approved here. The implementation agent reports d7 metadata/core/backend/
Docker checks; those are separate scopes and were not independently replayed.

Exact SHA256 manifest (reviewed portions, not every unrelated line in each file)
also resides at anv-v2-provider-recovery-early-review-d7cf280-hashes.json:

```json
{
  "ANV:AGENTS.md": "779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795",
  "ANV:docs/design/PODMAN_V2_JOURNAL.md": "bfc71195937adf1134613875543188d16a4e722c2f733250472518506d165631",
  "ANV:docs/design/PODMAN_V2_FORMAT.md": "019657f7c98ec14a9a18365f0dcb1ea0bb99f2987e687556770b081d17c1630e",
  "ANV:docs/design/RETAINED_CUSTODY.md": "be673f710c54064827f16e6809d61e283972b3d718b11e616857a79e2fe1a9d8",
  "ANV:harness/evidence/069-early-v2-journal-review.md": "46f08fe0410700a20d01d69286e89d273b932b6e11632b88289972a757538350",
  "ANV:harness/evidence/074-early-v2-storage-review.md": "d3d4c5b7003c035a0325442989187319b9c3067b8d09339e37d1e11cf3145144",
  "ANV:internal/guard/podman_journal_model.go": "d671ff530fb007846fb8682e770c895dffa565c3ad5f7493a7e131fdc3d3e2c9",
  "ANV:internal/guard/podman_journal_store.go": "18a67940806e6df64e6625ff270040cc440c3a10ab3812e4c784468f3b9ab86d",
  "ANV:internal/guard/podman_journal_binding.go": "fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa",
  "ANV:internal/guard/podman_journal_binding_linux.go": "1ef5d81ce93d98a0744889bf2ffdbf9709bfe79e7cb76fc4240d57e03757add0",
  "ANV:internal/guard/podman_operations.go": "05b335bddb8cd154ec958ba5143ff0d1a7cab9c5d1c61cfedc54fe7002be340d",
  "ANV:internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "ANV:internal/guard/podman_api_linux.go": "ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30",
  "ANV:internal/guard/kernel.go": "aae3a97ae1bdfb93575c510f179dd7113dc8cdb217acc7f8a8c1d44a5a4533c1",
  "ANV:internal/guard/kernel_linux.go": "b04d2c94d188286d722600bac9884708bcbd48f9a21f7afbd5ed1d813174c85d",
  "ANV:internal/guard/kernel_session.go": "72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5",
  "ANV:internal/guard/volume_parent_linux.go": "55684eb5e802e6cdd9ca6404c63963936c0b83850756c2941154bfe5507bdc07",
  "Podman 4.9.3:libpod/runtime_ctr.go": "8916d514ad29d71899ffd2162eacf1bbb05b15239c1767f24d89d207d3d105d0",
  "Podman 4.9.3:libpod/container_api.go": "148ace343f61bad110c24906cb590a0a64888c28856b3005981a68d9e4172a8b",
  "Podman 4.9.3:libpod/container_internal.go": "1cb63a82bc0f6b39a5abf4130656605f9604b95d87b61314370d7f75e7390de0",
  "Podman 4.9.3:libpod/container_exec.go": "8abc266e7978101c97d5042a59598173a44c4ec99e6dc73444f5c75b173d3fe7",
  "Podman 4.9.3:libpod/oci_conmon_exec_common.go": "c21ee2339bfd5c60f1685995e60ca773c1312b8fcf81710e2ae72e6094508ccd",
  "Podman 4.9.3:libpod/oci_conmon_common.go": "7f8eb731cda172c57b6ddefbe6e359a8beb26733d0cf61c11278a4147e27b94b",
  "Podman 4.9.3:libpod/runtime_volume_common.go": "9f6ff51fd2a4b249681037bb579c7626496300533f5f9ae8d0e4d6c5528e3a90",
  "Podman 4.9.3:libpod/volume_internal_common.go": "cadbf406d5dd4851671fe714df203ce347f09e85328b51039d7c315a42bc584f",
  "Podman 4.9.3:libpod/volume_internal_linux.go": "a0f0c5a2df1e1b200b2808f715f140690e759e3dd6dd8c32c1e07db43e2c042e",
  "Podman 4.9.3:libpod/volume_internal.go": "fc20fa563bef6def589a769431c4f1db6c673354dfed479d70fe93cde1725855",
  "Podman 4.9.3:libpod/sqlite_state.go": "0aa92c6565c8b509b39ea190029a33a616866c31961337734aa61f1430893cf2",
  "Podman 4.9.3:libpod/boltdb_state.go": "4dced71459a6cfced6c8c118849f19a1c3bdd3e0af53d8304685da6c2a25bebd",
  "Podman 4.9.3:pkg/api/handlers/compat/containers.go": "0bf33c1bd5cb5cc31f7c1e76bb76e683d9f25c60f470e27a36d536509891997b",
  "Podman 4.9.3:pkg/api/handlers/compat/exec.go": "8df13ca5c9661a891ff564be0474ceecba76116bcbc748b8371aae09e64cb16a",
  "Podman 4.9.3:pkg/api/handlers/libpod/containers.go": "c42c5f31fd48b2b18f03bdba325dd68a9cb4f5953eb65416e0daddda02345b04",
  "Podman 4.9.3:pkg/api/handlers/libpod/volumes.go": "a662a6ed6609803105bc1958f329cccc8c9d51af1b29994472bed9b627d41709",
  "Podman 4.9.3:pkg/domain/infra/abi/containers.go": "2a7dd8790612b79d40e611766ee65998b4cc74d3db2a8ca56666ce9780e45a39",
  "Podman 4.9.3:pkg/domain/infra/abi/volumes.go": "787c69f44dba1f3cb833e2cef05bf49484798b19e1979c8598e6acb3f162691c"
}
```
