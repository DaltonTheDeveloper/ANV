# Required provider and quiescence gates

Provider-journal integration and recovery are unimplemented. Metadata proof at
d7cf280 (075/078/079) supplies no deletion or Work authority. Read the complete
[early provider review080](../../harness/evidence/080-early-v2-provider-recovery-review.md)
before implementing these gates. It records exact cached4.9.3 source hashes and
ordering, not installed-runtime attestation or a reproduced survival/race.

The internal [native retirement snapshot component](NATIVE_RETIREMENT.md) passes native Linux
snapshot qualification at153258c. It has no durable journal or provider/recovery
integration. Its
read-only snapshots cannot satisfy the action barrier in gate4 below.

1. Add typed Present/Absent/Unknown exact-CID/derived-volume reads on the same
   independently validated service/boot/profile binding. Malformed/missing state,
   identity mismatch, transport failure or changed binding is Unknown. Recovery
   ownership must validate state-neutral policy in supported running/paused/
   stopped/removing states; a created-only validator is insufficient.
2. Never DELETE an already-absent CID. Cached ABI ContainerRm can invoke an
   external-storage removal path despite ignore=false. Present+owned also does
   not justify retrying an earlier unknown DELETE: the old handler may remove
   the DB entry between the read and the next lookup. Bounded read-only waiting
   or unresolved retention is the conservative scope until an independently
   qualified atomic authority/action barrier exists. No weaker CLI/host fallback.
3. Persist a validated known-CID native quiescence locator before supported start
   ACK: mapped cgroup2 root/ancestry and exact leaf/native identity, init PID/birth,
   same boot/service/profile/policy. Derive it from strict actual live measurement.
   Existing parent-only/no-locator histories cannot supply this authority. A fresh
   read-only helper must prove old-init retirement and whole-domain subtree
   emptiness/removal under unchanged mapping, without signalling reused PIDs or
   scanning unrelated processes/cgroups. Unknown mappings/layouts remain Unknown.
4. Establish a no-further-action barrier before quiescence and repeat checks at
   cleanup/completion boundaries. API DB absence can follow cleanup errors; two
   empty samples or a delay is not a barrier. Cached exec/stop/remove lock and DB
   behavior needs actual native error/late-action qualification. An absent CID
   without a valid locator remains unresolved.
5. Join owned IO pumps and release every live tmpfs/candidate/archive/data/mount
   reference before unmount. Retain only independent parent ancestry and required
   read-only process/cgroup custody. Lazy MNT_DETACH separates namespace absence,
   task quiescence, controller-owned handle closure and memory erasure; do not
   claim global FD/RAM/swap erasure or protection from trusted-root snapshots.
6. After proven CID absence/quiescence, validate exact volume schema and persistent
   parent before one non-force removal. Completion needs API volume absence and
   final derived-parent absence under present unchanged pinned ancestry. Missing/
   replaced ancestors, symlinks or IO errors are not parent absence. Never host-rm,
   umount, prune, restart/adopt a service or reuse the transaction to force success.
7. Split actual fixed lifecycle mutations at durable per-operation gates. Wrapping
   the current batched create in one begin/ACK is insufficient. Publish started
   before every mutation and ACK only after real error-free request-bound/native
   proof. Candidate/error never becomes ACK. Publication poison must suppress
   automatic unjournaled cleanup; close local handles and retain records. A budget
   block may use reserved verified cleanup. Recovered views never resume Work.

Before admission, run actual native amd64/arm64 boundary SIGKILL, delayed create,
pending long-lived exec/subprocess, paused/lost/error DELETE, presence→delete race,
external-storage fallback exclusion, volume lost reply, held-Data-FD lazy unmount,
native locator/ancestry replacement, repeated done and changed binding controls.
The review specifies the full matrix. Synthetic metadata ACKs and cached source
cannot replace these runtime results. Preserve Docker V1/Trusted/Work and six-native
storage regressions. VM/WSL2/PTY/auth/online/full-product gates remain separate.
