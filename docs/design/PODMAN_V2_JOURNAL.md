# Proposed Podman V2 recovery and Work admission

V2 metadata storage/model/binding pass bounded review075 and actual six-native/
Linux service-intent acceptance atd7cf280 (078–079). Provider operation journaling,
quiescence/recovery and common Work remain unimplemented.
Early independent design review069 approves no runtime admission. The verified finite exec
and frozen archive component at ce230b8 remains internal. Public Work/Trusted/
recovery still select Docker and all80 full-product cells remain pending.

The retained per-operation session and independent post-first-mount parent helper
now pass bounded review070 and actual native Linux controls at221bcde (072–073).
See [retained custody](RETAINED_CUSTODY.md). They do not supply persistent journal
authority, first-mount custody or a complete common Work loop. The requirements
below remain the integration contract; completed helper proof must not be silently
expanded to those missing scopes.

The concrete storage contract and capacity/failure limits are in
[PODMAN_V2_FORMAT.md](PODMAN_V2_FORMAT.md); early storage review074 is separate
from final implementation/native proof.

Read [the complete early review](../../harness/evidence/069-early-v2-journal-review.md)
and its [exact reviewed proposal](../../harness/evidence/069-reviewed-v2-proposal.md)
before editing. The next implementation must make these choices concrete:

1. Retain a closeable native kernel/process and live tmpfs custody object through
   Work admission, input, execution and frozen export. Repeated kernelCheck calls
   currently close their descriptors; old identity values alone do not retain
   the proposed session lifetime. Recovery obtains fresh teardown observations
   and never resumes an interrupted coding session.
2. Add native named-volume parent custody under validated private ancestry,
   independent of whether _data is mounted. Actual native amd64/arm64 tests must
   prove its identity persists across mount/unmount and rejects replacement,
   aliases, foreign metadata and remounts. A live tmpfs inode is a separate
   short-lived identity and cannot serve as the persistent recovery identifier.
3. Specify bounded canonical V2 intent/events, service/native epoch binding,
   individual record-custody guarantees, exclusive transaction lease, durable
   start/candidate/ACK ordering and permanent poison on publication failure.
   Persist resource-create started before the API can run; candidate IDs grant
   no action authority. Preserve partial records. Unknown allocations cannot be
   retried, promoted by inspection or settled by404. Define volume-ACK-only cleanup
   and every fault window explicitly; unsupported windows must remain unresolved.
4. Implement typed Present/Absent/Unknown cleanup separate from existing remove.
   An acknowledged immutable CID can converge after a lost DELETE reply once
   authenticated absence is established. A candidate-only create cannot. Verify
   exact ownership if present, then CID absence before separately validating and
   non-force removing the exact volume. API absence with a remaining/replaced
   native parent stays unresolved. No host deletion, prune, service restart,
   endpoint discovery or transaction/name reuse is permitted.
5. Admit common Work only after these capabilities and actual positive/negative
   tests pass. Require explicit initialized runtime state and selected service;
   refuse vault/key/guard/trusted mixing. Preserve Docker V1 formats and signed
   authority. The finite helper must not silently accept arbitrary borrowed input
   or PTY modes. Unknown command/process outcomes require exact teardown proof,
   with no patch or successful completion claim from client disconnection.

The review contains the minimum state table, semantic interfaces and fault/native
acceptance matrix. Implement and independently review each prerequisite before
project intake. Static design review and core/parser tests cannot replace actual
mount cycles, SIGKILL/paused recovery, delayed creates/deletes and kernel checks.
Native VM/WSL2, host/VM loss, real agents, PTY and the remaining full product scope
retain their own mandatory gates; rootful native Linux proof cannot waive them.
