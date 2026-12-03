# 142 private interactive Podman workflow; native acceptance pending

Source2c633c0 has started [exactly four native PTY jobs](142-native-pty-started.json) in [run47026793066](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47026793066). They are not qualified yet.

The finite Podman path could not interact with a terminal coding tool. This
increment connects owned foreground Tty IO and bounded resize to the existing
source/seed/candidate/owner-patch and product teardown path. It remains private:
public Podman dispatch and complete cancellation cleanup are unfinished. No
platform, backend, online or full-product gate is promoted.

## Implemented flow and boundary

The owner captures validated terminal custody before allocation, opens separate
nonblocking OFDs without changing borrowed flags, and refuses closed standard
descriptors, wrong access/session/foreground or zero geometry. Raw entry follows
the actual authenticated101 raw-stream upgrade. Source encoding, journal and
resize/cleanup reserves are planned before service/resources. No key or auth
input, host source/home/vault/socket mount, inherited host handle or new network
policy is added.

One serialized owner handles journal/API controls; pure IO pumps touch neither
controller nor journal. Cancellation closes the owned socket and joins all pumps.
Real input/socket/bound failures latch and cancel controls, including a blocked
resize. Normal EOF can suppress only the intentional stop of a healthy pending
owned read. It cannot hide a prior failure. Initial resize needs exact running
readiness and a real ACK; up to16 total controls have durable begin/ACK and fresh
full native gates. Only undispatched geometry is coalesced.201 proves a ctl write,
not the guest geometry; native tests must observe the guest separately.

Raw EOF/detach alone gives no result. Exact exec/CID/Tty terminal inspection,
full post-ACK native checks and terminal restore precede freeze/candidate reads.
The same normal seal closes data custody and uses product-owned exact teardown.
Errors clear every structured result and withhold files/patches. The existing
owner Stage fixture revalidates the change plan, separate Git tree, retained
original bytes/inode/mode/mtime and exact resource sets. No automatic host patch.

Continuous foreground ownership remains required: host job-control handoff is
unqualified. Early-terminal/concurrent initial-resize completion conservatively
refuses. Active/unknown-exec cancellation stops local IO/restores when supported,
withholds results and retains unresolved resources; it is NOT complete cleanup.
Stop/kill/wait shortcuts remain excluded by the139 pinned-source review. Binary
patches/original executable-mode enforcement and all broader unsupported scope
remain explicit. Host/daemon/reviewed-image trust remains unchanged.

## Review findings, fixed before native execution

- Access/restore/FD intake: reject ioctl-only access, preserve newer owner state
  on pre-raw errors, mark restoration before raw attempts, refuse closed standard
  slots and fresh descriptors below3. Setup stays canonical until upgrade.
- Actor: latch input failure even if EOF wins selection; cancel controls on IO
  failure; perform full native checks after resize and terminal ACK publication;
  require initial ACK even when EOF races; clear partial results on errors.
- Fixture: exact complete LF/CRLF markers reject size prefixes; each project case
  has a fresh owner process and PTY, avoiding cross-channel/cross-case confusion.
  Capture restoration before closing the parent slave, then bounded-drain real
  TTY+stderr EOF before hashing. Only PTY EIO represents EOF. Protected owner
  reports are reconstructed and compared; contiguous per-case slices/hashes and
  at least two resize pairs bind to the correct agent exec window.

The reports preserve original findings and exact static source scopes. They are
independent automated reviews, not native execution or human certification.
[Actor security](142-security-actor-review.md),
[fixture security](142-security-fixture-addendum.md),
[backend actor/initial control](142-backend-actor-review.md),
[final fixture addendum](142-backend-fixture-final-addendum.md).

## Validation and real native acceptance

Local Go1.27.4 full race passes (guard58.472s), vet passes, all31 Python tests
pass. Actual local terminal controls plus a synthetic HTTP peer exercise raw
buffered bytes, original flags/restore, initial+changed geometry, failed input
and blocked-control cancellation (8.560s); they are not installed Podman proof.
Resize wire/schema/unknown/no-retry controls pass. The launcher is source-bound
and rejects optimized Python. Privileged provider tests skip locally.

New podman-pty.yml has four native Ubuntu24.04 AMD64/ARM64 × legacy/signed jobs.
Each keeps the existing prelude and runs two independent full-edit/test project
cases, with real exit0 and exit7. Root-only fixture control uses its own PTY;
owner reports stay on stderr while guest stderr merges into terminal data.
It requires actual24×80 and40×100 guest observations, guest interrupt handling,
TTY subprocess/created-Go-test completion, exact per-case restore/EOF and normal
owner patch/resource/journal checks. The Go fixture aggregate remains900s,
outer process1000s, job45m; provider/resource/cleanup limits are unchanged.
The existing six finite/recovery jobs remain required separately.

```sh
python3 harness/podman_discovery.py amd64 podman-pty-out --managed-service --work-flow --work-shard pty-legacy
```

Use the documented disposable rootful prerequisite, a fresh output/profile, both
pty-legacy/pty-signed and actual arm64 as well. Actual results are pending.
No synthetic peer, unrun fixture, cross-build, metadata boolean or historical
component pass counts as native PTY qualification.

## Latest finite results remain partial

Atcf327a5 all16 finite project cases pass in both architectures, plus AMD64 fresh
cleanup-only recovery. Five of six shards pass. ARM64 recovery failed the existing
source-free lifecycle prelude before recovery, narrowed to HTTP exchange transport
during fixture DELETE. Its exact transport cause/request receipt remains unknown;
no later absence or passing other run creates an ACK/retry grant. Positive full
Work logs and the failed original ZIP are in [142 finite results](142-finite-results.json).
Earlier01a results and817 aggregate failures remain separate historical evidence.
New source invalidates affected artifact proof until rerun.

Full release remains BLOCKED/all80 pending; goal ACTIVE. Required VM/WSL2/native
equivalence, portable trusted application injection, dependencies/network policy,
separately limited real agents, packages/reproduction and final review remain.
Runner/account choices are deferred. No merge/publication or full-product ETA.
