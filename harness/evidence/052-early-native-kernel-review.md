# ANV native kernel measurement: early design review

2026-12-02. Baseline `c55adbe315f4581e097d05b30eae62717bc37581`.
Design review of the new PODMAN_WORKSPACE.md kernel contract and baseline
request-bound Podman API/Unix-peer transport. No product edits, commits, pushes,
privileged execution, daemon or network requests. A read-only own-process test
was run as UID 1000. Draft measurement implementation is a separate review.

The internal synthetic-fixture-only, known-CID scope is appropriate. It must not
become a public arbitrary process/CID probe, Work/recovery admission or a claim
of full native/backend/online completion. The risks below are design constraints,
not findings about unimplemented code.

## K1 — Establish PID and filesystem namespace mapping before target reads

The daemon's numeric container PID and the observer's /proc/PID can refer to
different processes when their PID namespaces differ. Require daemon peer and
observer PID namespaces to match before target inspect/read. Explicitly check
mount/user/cgroup namespace/root assumptions; a proc filesystem type alone does
not establish which PID namespace it represents. /proc/self's numeric PID must
match native getpid in the observer's namespace. Unknown mappings refuse rather
than attempt heuristic translation or inspect an unrelated process.

The implementation agent adopted this requirement in its draft mapping plan:
peer/observer pid,mnt,user,cgroup equality, actual proc filesystem, self PID check,
and daemon-root/supervisor-root metadata comparison. This design report does not
verify that draft implementation. Checking only the daemon root metadata is
distinct from traversing a target container root; the latter remains excluded.

For target lifetime, open a pidfd and the native PID proc directory, establish
birth/identity consistently, and keep them until the final check. A pidfd does
not make a later pathname immune to PID reuse. Read target metadata relative to
the pinned proc directory, check live pidfd state, reject exited/zombie/missing
objects, and repeat the same authenticated CID/PID/state plus birth/membership.
Do not rely solely on equal numeric PID/start ticks; exact cgroup-CID membership
is another necessary binding. Unsupported pidfd/proc behavior must refuse.

## K2 — Mount options are not current inode ownership or host-bind proof

Tmpfs uid/gid/mode mount options are mount/root-creation settings and can differ
from the current root inode after chmod/chown. To assert current /work mode 0700 and
UID/GID 65534, use metadata on the independently known owned host tmpfs-volume FD;
mountinfo alone is insufficient. The agent has adopted this draft approach:
exact volume name/transaction/label and provision-derived path, strict API mount/
volume validation, protected parent chain, directory fstat ownership/mode,
fstatfs tmpfs size/device, correlated /work mountinfo device and root '/'.
No file contents or target-root traversal is needed or authorized.

Preserve existing strict no-host-bind/runtime-mount policy. Bind mounts can
share a filesystem and mountinfo can omit useful original host pathname context;
it cannot independently prove that an arbitrary mount is the intended new RAM
volume. Correlate the exact API object and pinned host FD. Reject unexpected
nested/overlaid /work mounts and conflicting mount representations.

Define allowed incidental proc/sys/dev and engine-generated mounts explicitly;
legitimate runtime mounts are not just root plus /work. Parse escaped mountinfo
fields correctly, distinguish per-mount/superblock flags and optional propagation
fields, reject duplicates/conflicts/trailing garbage and normalize only documented
kernel size/unit renderings with overflow checks. A read-only root may be a
read-only bind/remount of a writable superblock; measure effective semantics.

## K3 — Cgroup path, membership, hierarchy and freeze must agree

Pin a real cgroup2 mount and a known safe relative leaf. Filesystem type alone
also permits a bind of an unexpected subtree; verify mount-root/path mapping.
Reject dot/dotdot, escapes, symlinks or ambiguous hierarchy rows. Do not clean an
unsupported /../ path into an apparently safe one. Bind the full immutable CID
to an exact supported leaf/component pattern, not a substring or loose suffix.
Verify actual known-PID membership and the same leaf identity before/after.

Read strict required actual controller values, not API-requested limits. Define
how ancestor limits, controller availability and effective CPU/cpuset ceilings
are handled; leaf values alone do not describe every effective limit. Specify
resident-memory versus swap policy rather than implying one memory.max value
limits all memory+swap. Unknown/unlimited/missing/wrong-type values refuse when
they cannot establish the declared budget.

Expected frozen state should agree across the authenticated API, cgroup.freeze
request and cgroup.events completion, with a live target and bound membership.
A signal-stopped PID is not whole-container freezing. Resource/freezer semantics
cover a subtree, not just the init process. Separate Running/Paused conventions
must remain backend-specific; do not import Docker booleans into Podman.

## K4 — Repeated running reads are not an atomic or continuous attestation

UID/caps/NNP/seccomp, namespace, network, mounts and cgroup reads can observe
different moments. Equal before/after values can miss an ABA mutation. State
what is actually proven; initial running checks are a preflight, not proof that
no intermediate mutation occurred. For frozen export, establish effective
whole-cgroup freezing first and recheck that exact identity/state before export.
A proc FD or pidfd alone does not freeze the task or its children.

List exact namespace kinds required private (pid,mnt,net,uts,ipc,cgroup for the
current profile); do not accidentally require rootful user/time namespaces to be
private or silently skip unsupported required kinds. Compare typed kernel
identities and pin descriptors where needed. UID/GID means all four status IDs;
require explicit supplementary-group and all supported capability fields rather
than accepting missing fields as zero. NNP 1/seccomp 2 alone does not attest an
approved filter's full syscall policy.

Only-lo interface metadata plus a private network namespace is useful evidence,
not the entire offline network-leak assertion. Existing actual network controls
remain mandatory. Measuring init does not by itself prove future exec/subprocess
credentials; that needs strict exec policy and the broader actual attack matrix.

## K5 — Preserve request authority, read-only scope and bounded diagnostics

New exact-CID GETs must use the same request-carrying authenticated connection,
service/provision/attempt binding, no redirects/proxy/ambient endpoints and a
deadline/body bound. Validate returned immutable ID, live PID/state and policy
against independent fixture inputs. No Podman CLI fallback or generic URL/proc
path option. No process environ/memory/target root/project-content read, setns,
ptrace, signal, mutation or implicit unfreeze is part of this measurement.

Bound every file/parser/table/count and reject missing, duplicate, malformed,
unsupported and overflowing policy data. Do not publish raw proc/mountinfo/error
payloads to agents or ordinary reports; mountinfo can expose host paths. Return
only derived assertions/known field diagnostics and nonsecret exact fixture IDs.

## Required tests and actual reviewer observations

Parser fixtures should vary one requirement at a time while keeping others valid:
UID/group/cap/NNP/seccomp omissions, namespace alias/change, duplicate/malformed
mounts, wrong actual inode mode, wrong tmpfs/device, cgroup path/membership/CID,
limits, freeze completion and PID replacement/exit. One globally permissive
control can fail only its first assertion and cannot prove each sensor works.

Actual managed fixtures need positive running/frozen/unfrozen/final-frozen checks,
known-CID/PID/service-change refusal, independent permissive controls and exact
safe restoration/cleanup. Namespace-mapping negatives must refuse before target
reads. Host volume mode negatives must verify current inode metadata rather than
only mount defaults. Native Linux amd64/arm64 results cannot attest other OS/VMs.

This reviewer ran only /workspace/scratch/anv-kernel-early-review-tfmvo0j3/own_proc.go
using Go 1.27.4 with GOPROXY/GOSUMDB off and local toolchain, exit 0. Own procfs type,
numeric PID mapping, bounded stat/birth consistency, recognized namespace link
formats, one unified cgroup row and a live own pidfd were observed. No raw paths,
PID/birth values, status, environment or project data were printed. Evidence:
own-proc.log in that same directory. This is own-process metadata proof only;
no container, daemon, cgroup enforcement or frozen state was attested.

The implementation agent accepted K1 and K2 constraints while drafting. Final
implementation review and actual capability execution remain separate; no Work,
recovery, public probe or full-product gate is enabled by this report.
