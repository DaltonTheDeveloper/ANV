# Early design review: Podman V2 journal, common Work and recovery

Baseline `ce230b8388d3cf8f907b2bc2bbce50981cbb2a0c`. Read-only design review of the supplied scratch proposal, PODMAN_WORKSPACE.md, existing V1 journal/locks/recovery and the relevant authenticated service/lifecycle/kernel interfaces. V2 is unimplemented. No implementation, daemon, network, privilege, delegation or runtime test was performed. Only this report was written. Finite exec/archive implementation and its separate review/native results are outside this review.

The proposal's main boundary is sound: bind a new Podman-only journal to the independently selected live service; keep candidate receipts distinct from durable acknowledgements; never settle an unacknowledged create from absence; and treat deletion of a known immutable CID separately. The following details must be fixed in the interface/state contract before implementation or admission. They are design prerequisites, not demonstrated vulnerabilities in an implemented V2 journal.

## Required design decisions and blockers

1. **Separate durable volume-parent custody from a live mount, and prove both lifetimes.** The proposed stable parent is the correct candidate; `_data`'s tmpfs device/inode must not be a persistent volume identifier. Persist the exact derived parent path, native parent identity and required metadata under the validated provision/graph/volumes ancestry. The named parent is intentionally UID/GID65534 mode0700, not root-owned; its root-private ancestors provide host reachability protection. Use a dedicated parent-custody opener that works before mounting and after unmounting. Existing `openKernelVolume` closes its parent handle and returns only a live tmpfs `_data` FD (`kernel_linux.go:150–183`); it cannot supply this durable/recovery contract. Native amd64/arm64 tests must show parent identity persists across mount/unmount while `_data` changes, and must reject renamed/replaced parents, symlinks, metadata changes and foreign volume metadata before removal. While Work is live, retain the current `_data` FD/device and reject remount/replacement rather than substituting the persistent parent check for live tmpfs measurement.

2. **A retained kernel session is a new interface requirement.** `kernelCheck` currently closes its volume FD and returned process lifetime at the end of every call (`kernel.go:460,465`). Passing only the old PID/birth/cgroup values into another call does not implement the proposed held pidfd/proc/cgroup/mount lifetime through intake and frozen export. Introduce a closeable session custody object, retained by the selected transaction, whose checks revalidate the held descriptors and exact current service/CID/volume at each required running/frozen boundary. Recovery after supervisor death cannot resurrect those lost FDs: its narrower authority is teardown of the durable known CID, with freshly validated supported state, not continuation of the coding session or a historical isolation attestation.

3. **Specify a canonical identity envelope and native-custody threat model.** Reconstruct and validate the selected service from an explicit independent profile argument, then compare the locally computed binding with the journal; never let journal strings choose an arbitrary endpoint or bootstrap a new service. `a.identity` already hashes a canonical domain/profile/path/attempt/peer binding, but a stored digest is not independent validation and is not an approval. Bind V2 domain/version, backend, fixed policy version, exact native image form, transaction, derived resource names, runtime-state root/lease identities and service digest. If the schema also stores the component identities, require them all to agree with the independently validated binding. Decide whether byte-identical replacement of individual journal/attempt files is prohibited: canonical contents alone do not prove native file custody. For that promise, anchor each create-only event's own native identity and fixed suffix/order to the intent/lease, or use an equivalent explicit custody mechanism; no raw response bodies belong in records. Unix device/inode identities are local, not globally unique or a portable backup format. Bind a trusted native boot/session epoch for V2, or explicitly qualify the unchanged-native-host assumption and prove restart/reboot refusal; do not advertise clone/VM/restore safety from device/inode and PID tick values alone. This is owner-private cleanup state, not tamper-proof storage against a trusted owner's unrestricted root process.

4. **Define durable event ordering and poison behavior, not just in-memory booleans.** Allocate a nonreusable transaction and native lease before a canonical intent; publish each resource-creating started event with file and directory durability before the API can run. Publish ACK only after the error-free, request-bound response and exact ownership/custody checks required for that ACK. A strict candidate CID may be saved as a candidate but never promoted on later inspection/absence or treated as a deletion target. Short writes, failed file sync/close/directory sync, failed custody checks and malformed event sets permanently stop new Work/allocation for that transaction. Preserve partial files; never overwrite/reconstruct/clear them to retry. A poison marker may reinforce the durable prefix, but cannot magically become durable when storage itself fails: the already durable started event is the unknown-create barrier. Specify whether cleanup after a journal-write failure is completely refused or limited to previously durable, still-validated known-resource teardown; no ad hoc new ACK or successful `.done` is allowed on a failed/poisoned publication path. Keep the native transaction lease held through final cleanup/retention decisions. Its release on process death does not establish completion of any daemon request.

5. **Known-resource recovery needs a separate, convergent path.** Do not restore fields and call current `podmanLifecycle.remove` unchanged. It begins with `owned()->inspect known CID`; after DELETE committed but its reply was lost, 404 prevents it reaching volume cleanup. V2 needs explicit `Present / Absent / Unknown` observations and durable known-CID authority. If resource creation was durably acknowledged and no unknown allocation exists, an authenticated exact-CID absence can settle a pending deletion: a late DELETE cannot create a replacement CID. A failed create or candidate-only state cannot use this rule. If the CID is present, require exact name/image/label/CID/no-pod/dependency/mount ownership before force-removal, with the existing narrow `depend=false,ignore=false,volumes=false,timeout=0` policy. Establish container absence before any volume action. For the volume, revalidate the persistent parent custody and exact owned tmpfs configuration when present; a stopped/unmounted volume need not expose a live tmpfs `_data`. Treat API absence with a remaining/replaced native parent as unresolved, not permission for host-directory deletion. Never force-delete a volume, prune, recursively delete host paths, adopt a new service or start/export a session during recovery. Never reuse this transaction/name after completion, including after uncertain deletion; volume APIs address names rather than immutable CIDs.

6. **Common Work admission must remain a separate gate.** Storage/recovery alone cannot admit source. The common loop must explicitly retain one selected client, journal authority, volume custody and kernel session through pre-start policy, real running/freeze/unfreeze checks, input, exec, frozen measurement/export and independent-background cleanup. Snapshots are not continuous attestation; a required check cannot be replaced by an old marker. Consume the separately reviewed exec/archive capability contract, including finite versus streamed input and borrowed-descriptor ownership; do not silently adapt arbitrary readers or PTY requests to a finite helper. CLI Podman selection requires explicit initialized runtime state/profile and a new allowed Work/check/recovery scope, with negative tests for key-file/guard/trusted/vault mixing. V1 Docker intents and trusted approvals remain Docker-only, with no fallback/downgrade or reinterpretation of signed V1 authority.

## Minimal interface contract

These are semantic operations, not a prescribed Go implementation:

| Interface | Minimum contract |
| --- | --- |
| Verified service binding | Immutable typed backend/domain/policy/profile/epoch/digest; explicit `current(ctx)` validation; every API request uses the same selected authenticated transport. |
| Durable journal writer | Exclusive native transaction lease; `commitStarted(phase)`, `commitCandidate(phase, fullCID)`, `commitAck(phase, validatedIdentity)`, `commitObservedAbsent(kind)` and `commitDone()` return durable success or permanent poison. Fixed bounded phase/suffix schemas; no caller-selected filenames or command data. |
| Recovery view | Strictly validated ordered event set produces only cleanup authority for durably known identities. Candidate and unknown-allocation states are distinct, never bool aliases of ACK. Loading never resumes Work. |
| Volume custody | `captureParent / verifyParent` independent of mount state; exact derived ancestry, parent native identity and metadata; a separate closeable live-data/mount custody handle for running Work. |
| Kernel session | A closeable retained pidfd/proc/cgroup/mount lifetime with fresh running/frozen checks bound to current service/CID/volume. Recovery obtains only fresh teardown observations. |
| Backend cleanup | Typed exact presence/ownership observations and known-CID removal reconciliation; exact non-force volume removal only after CID absence. No generic CLI stdout interpretation or arbitrary URL/command surface. |
| Common Work | Requires those capabilities and durable gates explicitly; any unsupported/unknown identity or input mode refuses before intake. Docker adapter behavior and V1 error/exit/cancellation semantics stay separately tested. |

Do not confuse the two leases: the service supervisor holds its exclusive service lease, whose conflicting lock is checked alongside peer identity; Work/recovery holds its own transaction lease. Attempting to acquire the supervisor's exclusive lease as recovery authority would conflict with the very live service required for this first scope.

## Minimum durable state machine

Each transition below requires the same service/root/lease binding. Later records without their required prefix, changed identities, duplicate/conflicting receipts and unknown same-transaction suffixes refuse. Acknowledging creation identity is separate from passing Work admission; policy refusal never grants coding authority.

| Durable prefix | Permitted consequence after crash |
| --- | --- |
| Intent only; no allocation-start record | No creating API may previously have been submitted under this contract. No resume; inspect only, or retain under a deliberately narrower first scope. |
| Volume-create started, no volume ACK | Unknown allocation forever in this first protocol; candidate/404 cannot settle it. No retry or completion. |
| Volume ACK + parent custody; no container-create started | Exact volume-only cleanup is possible under explicit custody and absence rules. If first scope deliberately requires both ACKs, retain this window as unsupported rather than claiming full crash recovery. |
| Container-create started, no container ACK | Unknown allocation, even with a candidate CID or immediate absence. No new create, source, deletion-by-candidate or completion. |
| Both resource identity ACKs durable | Only the explicit in-process admission path may continue while its original lease/session is alive. A recovered process gets exact cleanup authority only. Record phase outcomes for start/exec/freeze/teardown; no coding-command retry or Work resumption after crash. |
| Known-CID removal started/outcome unknown | Re-inspect exact identity; present permits validated exact removal, absent permits a durable container-absent observation. In-flight start/exec targeted at this same CID must be covered by actual teardown/quiescence tests, not treated as a new resource create. |
| Container absent durable | Revalidate volume custody; remove only exact non-force volume or establish exact API/native-parent absence. Unknown create elsewhere still prevents completion. |
| Both known resources absent | Commit distinct V2 done only with a consistent nonpoisoned record set and current native/service binding. Retain every record. Repeated recovery rechecks actual absence and lease/binding; done is not permission to adopt a restarted service. |

Keep writer and backend mutations serialized per transaction. A started-but-unacknowledged allocation must not be erased when known-resource cleanup occurs. For pending actions against an acknowledged CID, define engine quiescence assumptions and test the actual API's locking/removal behavior; do not infer that a client disconnection killed an exec or completed a request.

## Required proof before the corresponding claims

- Canonical parser/state tests for every missing/null/type/duplicate/trailing/oversize/unknown field, conflicting/out-of-order event and candidate-versus-ACK distinction; mixed V1/V2/backend/profile/policy records must refuse before any provider call.
- Failure injection at open/write/short-write/file-sync/close/directory-sync boundaries; poison forbids later allocation/intake and success markers. Actual native process death must release the transaction lease without clearing started/unknown state. Retain and refuse replaced/copied/hardlinked/symlinked roots, leases and records according to the chosen custody contract; never claim power-loss proof from process-kill tests.
- Delayed create acceptance/commit after cancellation and after a 404, with and without candidate CID: no retry, deletion authority or done. Test the volume-ACK-only window explicitly.
- Lost/late known-CID DELETE response, stopping/paused orphan, already-absent CID, lost volume-removal response and repeated recovery: exact convergence without broad deletion. Foreign name/label/image/CID/parent, unavailable API and service change before/after every request must prevent mutation/completion. Prove in-flight exact-CID exec/start cannot survive a claimed complete teardown.
- Real native Linux amd64 and arm64 parent-custody mount/unmount controls, live remount/PID/namespace/cgroup identity refusals, CLI SIGKILL at every durable boundary, same-service exact recovery and service restart/replacement refusal. Verify no source/input reader is consumed until all required admission gates pass, then actual edit/test/applicable patch/original retention with cancellation/failure producing no patch.
- Preserve Docker V1/Trusted behavior and actual Docker Work/recovery regressions, plus six-native private-state/parser/lease controls. Those storage tests do not attest Podman outside native rootful Linux. VM/WSL2/rootless, service/host/VM loss, cross-host restore, PTY/online/auth/full-text/dependency/network and final package/full-product gates remain distinct; V2 should refuse them rather than inherit Linux proof.

## Validation/provenance

Static source reads/searches and `git diff --check` only (exit 0). HEAD remained `ce230b8`; unrelated parent evidence/checkpoint edits appeared during review and were not reviewed. No V2 tests or runtime results exist to attest here. Implementation and bounded final review remain necessary. All-80 full-product completion remains pending.

Exact SHA-256 hashes of proposal and relevant reviewed sources:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
aba636509aeaa085939647101279be1c0a1d77938af8f57820735ac5edf9e603  docs/design/PODMAN_WORKSPACE.md
ff66b4bd71f30ff6936f4835920cd7fb4ac52492471c13faa541d9e8b5bc8b98  /workspace/scratch/anv-podman-v2-journal-design-notes.md
0bf4c1959ad1c80f1da6e059c06b641113de5ed15eb57ce224121c5ea87e8920  internal/guard/journal.go
5f7cb3720611be6676e1e1fdf40ee7ec791ab698b1868743c8116e65bb96faad  internal/guard/journal_test.go
7c46ff6a4eff7bc9b7f5c3c5f15c20646b5e91ccc1bae22d37e1c9ddceec496e  internal/guard/journal_lock_unix.go
1bf2862b962607f8f0d59eb7ed773d286ab81aab56e7a5bd96b84ca3f3cbcbb4  internal/guard/journal_lock_windows.go
b9bea85b275661861f65928ef16af5703543cf74b41ffc8fa1652e374d10465d  internal/guard/recovery.go
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30  internal/guard/podman_api_linux.go
979d2fadd95a9d26b778a226c76c8fda2b0bc33c02761bf403fe530cb3395438  internal/guard/podman_operations.go
25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b  internal/guard/podman_service.go
36665c8788719568b16d7eb05d2bdea238211c2fc81319135d1ebe30cddcb272  internal/guard/kernel.go
cc91693bcd70acf4071b72a15517ca84f25e3dc38b41b711e3fe12c305edf13a  internal/guard/kernel_linux.go
e45c36fb72f1224f6cd058f01322c5296397eb807d49ad36c4326e99a3fcf0e6  internal/guard/work.go
5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030  internal/guard/backend.go
0f6f0af74781c79d2f18e64aadc19f0ee014ecd14f535b2f9f7ade540a29fdef  internal/securefs/identity_unix.go
d9a6f3db12b6502136a90571d7f3dbb3223a20bdf46ee1fac3ed5e2a703841f3  internal/securefs/fs_unix.go
e75ca43d294dee20d54d0a905286bfda9f0554534d9222c1597fcd2259a49bfe  cmd/anv/main.go
```
