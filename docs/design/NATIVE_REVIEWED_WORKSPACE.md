# Complete reviewed sandbox changes: native retained-memory export proposal

Status: experimental implementation; sourcee04b1c8 passes42actual native Linux
Docker component cases linked to candidate bytes (evidence137). The full product
and other required platform/backend paths remain incomplete. Earlier pre-tool
refusals remain unexplained; a later pass is not a root-cause diagnosis.
The four distinct commands, native reader, capability check and synthetic
acceptance driver are implemented following early122/124/125 and bounded126
review. Local tests do not qualify native root Docker or the full product.
The manual owner-copy workflow already exists. This design replaces the new sandbox mode's proposed whole-TAR
export in REVIEWED_TEXT_CHANGES.md; it does not change existing commands or
complete the full cross-platform contract. Source-pinned backend review122
examines the transport alternatives. Experimental commands are callable only on
the narrowly checked native rootful path; no release qualification follows.

## Smallest usable flow

Add distinct `work-changes` / `work-changes-pty` and signed `project-` commands,
using the existing snapshot/public signer/digest/image/patch/program inputs plus
the canonical public change plan and its owner-held review digest. Existing
`change-plan` and `project-change-plan` produce that plan. No unlock key is
accepted. Validate all inputs before allocation, and revalidate original
snapshot, signer and plan after exact cleanup before exclusive patch output.
Use stage.PatchChanges to preserve empty-present versus absent, authorized
all-file deletion, optional creation and explicit text100644 convention. Apply
patches only into a separate synthetic owner copy in acceptance tests.

The new mode initially requires native Linux AMD64/ARM64, EUID0, actual rootful
Docker, the fixed local socket and protected default `/var/lib/docker` data root,
same-host native procfs and cgroup-v2 mapping, pidfd/openat2/statx and effective
freezer. CLI never elevates, changes host permissions or silently falls back.
Unsupported capability/setup must refuse clearly before source/tool admission.
Old commands keep their current admission and behavior. Non-root, VM, WSL2,
macOS/Windows and Podman paths remain required unfinished scope; this bounded
increment cannot complete or redefine the cross-platform goal.

## Direct candidate reads instead of daemon absence inference

Retain a supervisor-only descriptor to the exact original Docker named tmpfs
root during the successful initial whole-container pause, before unpause/source
copy/tool execution. This is an existing Docker-owned memory volume, never a
host source/vault mount or a new agent-visible path. Keep handles through final
export validation and close them before exact container/volume cleanup. Handles
cannot be serialized, reopened by recovery or reconstructed after interruption
as original custody. Existing source-free transaction cleanup remains separate.
Every retained file/proc/pidfd/socket handle is CLOEXEC and is never passed in
ExtraFiles, tool arguments, input or environment. Actual subprocess/guest controls
must prove those supervisor handles are unavailable, with independent positives.

At final effective freeze, read only the reviewed union of at most128 candidate
paths beneath that retained root. Ignore unselected caches/scratch entirely;
they gain no output authority. No directory walk, TAR/PAX parser, HTTP path-stat
or160MiB intermediate archive is necessary. The current1MiB/file,16MiB aggregate
text and128MiB tmpfs limits remain. Directory/file operations use only bounded
components and retained descriptors, with context checks between operations.

Walk each candidate's ancestors top-down through nofollow/no-magiclink/no-cross-
mount native opens. Verify ordinary directory identities. An absent ancestor
is established only by raw native ENOENT at its verified held parent. A symlink,
special or file ancestor, mount crossing, inaccessible/IO error, lost identity
or ambiguous syscall result refuses the entire result. Never convert a later
secure read failure into absence or retry it as deletion.

For a present leaf, open nofollow/nonblocking beneath the held parent with
openat2 beneath/no-links/no-magiclinks/no-cross-mount resolution, then require a
regular single-link inode, bounded size and native before/after identity. Check
the name still identifies that inode. Refuse sockets, FIFOs, devices, symlinks,
hardlinks, binary/non-LF/oversized text and literal .anv values. A raw ENOENT at
the verified parent alone yields absence. Absence is then passed to the existing
owner plan: missing selected paths require delete permission; optional creates
may remain absent. Membership, not byte length, distinguishes empty from absent.

## Original endpoint, process, mount and freeze binding

Keep the existing fixed CLI endpoint and all existing Docker image, container,
volume, environment, offline network, namespaces, non-root UID/caps/seccomp,
read-only root, quotas, input-copy and exact cleanup/journal checks. Add a narrow
Docker native observer; do not relax or genericize Podman's separate closed
libpod mount/cgroup/provision policies to make this mode pass.

Before allocation, bind the root-owned fixed socket path identity and probe its
connected Unix peer credentials. Retain dockerd process PID/pidfd, proc/birth,
executable identity and same observer PID/mount/user/cgroup namespace/root mapping.
Bracket each transaction gate with current endpoint/peer/native lifetime and
existing Docker engine-ID observations. This is protected CLI endpoint/daemon
binding, not a claim that ANV authenticated the CLI's independently opened sockets
or implemented a same-connection HTTP transport. No proxy or agent socket is added.

After create/start/initial pause, strict inspect must bind exact original CID,
transaction label, image/policy, Running=true, Paused=true, init PID, original
volume name/label/options/mountpoint and the single `/work` mount. Retain init
pidfd/proc birth and exact Docker cgroup path (closed `/docker/CID` or
`/system.slice/docker-CID.scope` grammar), native cgroup root and identity.
Validate same-host proc/cgroup mapping, effective cgroup.freeze/events and member
presence, not just Docker's Paused boolean. Repeat running/frozen observations
at the corresponding gates and before/after final reads. Any changed/lost/unknown
process, namespace, group, endpoint, mount or effective freeze withholds output.

Pin every protected host prefix without following unverified links. Root-owned
nonwritable data-root/volumes/per-volume parents admit native Docker's0701 local
parents. The data-root additionally limits ordinary host pathname traversal:
root:root0700 or0710 with no extended access ACL. This is not proof that no
external host writer exists: `/proc/PID/root`, cwd/fd aliases or previously held
descriptors can bypass pathname restrictions. The existing SECURITY.md and threat
model explicitly trust the owner host and exclude hostile same-UID host processes;
this proposal preserves that prerequisite and adds no multiuser-isolation claim.
All agent-controlled processes must remain within the original guarded cgroup,
private proc/namespace and whole-container freeze boundary. This new mode never
chmods or adopts an
existing directory. Check the mounted `_data` root is original128MiB tmpfs,
UID/GID65534,0700, and retain device/inode/mount identity.

Match that root with `/work` in the verified original init's filesystem using
only its fixed native proc root magic link followed by a nofollow work entry.
Require equal superblock device/inode, mount root and effective `/work` options,
and no child mounts below `/work`. Host and container mount IDs may differ;
retain and revalidate each namespace's own original mount ID separately. Reopen
only for comparison against the original held descriptors, never to replace
custody. Path substitution, detach/unmount, remount, changed native mapping,
changed permissions/ACL, proc exit/reuse or unexpected mount refuses.

Actual native evidence130 observes Docker named-volume host `shared:N` and guest
sole `master:N`. The new closed branch accepts private guest propagation, or
only that canonical sole guest master bound to the original sole host shared
group. It stores both original propagation strings and requires exact continuity
with the original namespace-local mount IDs/inodes. Guest shared, unknown or
additional tags, wrong groups and changed original state refuse. No volume-option,
V1 journal authority, default Work or Podman policy changes are made by this branch.

This one-way slave is distinct from private propagation. A privileged host can
introduce a child mount visible to the guest while it is live. The trusted owner
host must not introduce sensitive mounts/content during a session. Current-state
and NO_XDEV checks withhold an unsafe export; they cannot undo earlier guest
access. This preserves the existing trusted-host/same-UID exclusion and does not
claim protection against host-originated injection or add guest capabilities.
Actual source-free controls require a valid marker's host/guest-view ingress,
kernel EXDEV and candidate refusal, child-mount current/collection refusal, exact
owned restoration, and guest mount EPERM before native qualification.

## Integration and qualification

Root implements the whole CLI/guard/native-read/patch workflow after early review.
Distinct new APIs carry reviewed candidate paths and return a membership-based
file map; old Work signatures/default paths remain unchanged. Stream and PTY
keep their existing exit semantics: a permitted stream tool failure may yield a
validated patch; any nonzero PTY client/restoration failure refuses, and PTY guest
completion stays unverified. Any native custody, read, context, final revalidation
or exact cleanup failure withholds the complete patch, even if earlier reads pass.

Run six actual native core/CLI tests with capability refusals off Linux/non-root.
Actual root-run canonical candidate fixtures on both Linux architectures must
create/edit/delete/test nested and empty files, all-authorized deletion and
ordinary unselected build caches, then prove exact applied trees and retained
originals. Include stream and actual owner-terminal/signed project workflows.
Require negative sockets/FIFOs/devices/links/hardlinks/parent substitutions,
unauthorized omission, empty-present distinction, mount/root/daemon/PID/cgroup
changes, raw error versus ENOENT, denied effective freeze, cancellation/expiry,
read/output bounds, changed owner authority and cleanup failures. Native test
fixtures may explicitly invoke their freshly built candidate as root; the product
CLI never auto-sudos. Keep all old isolation/recovery/PTY refusals and exact cleanup.

Preserve exact source, versions, canonical binary hashes, positive controls and
failed attempts. Offline replay should reuse the existing source/PTY validators
and narrow candidate checker rather than duplicate broad backend evidence for
each minor change. Full platform/VM/online/Podman/packages/final review gates stay
BLOCKED until their complete required acceptance passes.
