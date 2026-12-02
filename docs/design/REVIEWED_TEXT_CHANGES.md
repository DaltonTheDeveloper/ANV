# Reviewed create, edit and delete operations (proposal)

The portable plan/patch and manual owner-copy commands are implemented locally
in120; native CI is pending. The sandbox commands and metadata/complete-archive
admission below remain unimplemented and disabled. The full cross-platform/VM/WSL2/online contract remains
mandatory. Existing stream/PTY commands, V1 explicit snapshots and signed V2
projection formats keep their current strict existing-file behavior.

## Owner review and commands

The separate manual surface is `change-plan` / `project-change-plan` and
`export-changes` / `project-export-changes`. It uses bounded native directory
reads over an explicit quiescent owner copy, not an agent or extracted archive.
Only checked native Lstat absence permits omission; a later secure-read failure
refuses. This does not implement or qualify container absence. Read the user
guide and120 reports for exact scope, cancellation and metadata conventions.

Add distinct `work-changes` / `work-changes-pty` and signed
`project-work-changes` / `project-work-changes-pty` commands. They receive the
existing snapshot/public authority/digest/image/patch/program inputs plus a
separately reviewed public change plan and its SHA256 digest. No unlock key is
accepted. The owner keeps both review digests outside agent control.

The canonical plan binds version1, the exact snapshot digest and an explicit
`mode_convention: "text-100644"`, with sorted
`create` paths and sorted `delete` permissions. A create path is absent from the
snapshot and optional in the result; a delete permission names an existing
selected path. Existing selected paths remain editable. Missing selected files
without delete permission refuse the whole result. Empty present files are
distinct from absent files. At least one baseline input is still required.
Presence uses map membership, not nonempty/nonnil contents. A successful result
may contain no files after every selected path was authorized for deletion;
do not apply the legacy map-length equality check to that result.
Create permission describes absence in the selected snapshot, not absence in
the owner's unselected repository. Manual application must detect any collision
with an existing host file; the supervisor does not inspect that repository.

Bound plan bytes, reject unknown/duplicate/noncanonical JSON, duplicate paths,
prefix/file-directory conflicts, hidden/reserved paths and platform aliases.
The union has at most128 paths, each ordinary UTF8/LF text of at most1MiB and
at most16MiB total exported data. Use portable ASCII components, reject Windows
device names/trailing dots and case-fold collisions across the union. Use a
component trie: `Src/a` conflicts with `src/b` even though their lowercased full
paths differ. Root .anv
keeps its exact inert-reference validation; creating or deleting it is forbidden.
No manifest, attestation, original dotenv, vault or host path becomes an input.
Signed project commands still require the unchanged V2 owner projection.

Validate everything before allocation and revalidate both retained snapshot and
change plan after the work/cleanup before exclusive patch publication. A plan
does not authorize writing to host source. Export stays manual review only.

## Frozen export and independent path observations

Do not infer deletion from failed `docker cp`, an error diagnostic, a missing
single-file reply or an incomplete archive. Keep the same image, UID, environment,
private namespaces, offline network, read-only root, tmpfs volume, effective
freezer and exact cleanup/journal rules. Add no helper container or host mount.

In the new mode only, read one complete daemon archive of `CID:/work/.` while
the whole original container stays frozen. The command uses the existing pinned
Docker client/config/socket and exact original CID. It must return successfully,
within the existing session context and a bounded archive subcontext. A cancelled,
truncated, oversized or nonzero copy yields no usable result. Complete physical
framing/logical traversal/EOF prove only archive completeness, not enumeration
of every filesystem entry. Pinned Moby logs and ignores some archive errors;
a candidate socket can be omitted from a valid successful TAR. Archive absence
therefore MUST NOT authorize deletion or conceal an invalid candidate type.

Before admitting this mode, implement and independently qualify bounded read-only
Engine path-stat/HEAD observations for each exact candidate and its ancestors,
under the same whole-container freeze and original exact CID. Bind observations
to the same protected local daemon endpoint/identity and container policy. No
proxy, fallback endpoint, helper container or agent socket access is introduced.
The precise transport/version/header/error schemas and positive same-CID probes
need their own concrete review before implementation; an arbitrary404, failed
request or matching stderr is not a missing-path receipt. Keep Present, proven
Absent and Unknown distinct. Unknown/error, archive/stat mismatch and an observed
link/special candidate/parent refuse the entire result. Only independently proven
Absent may permit an owner-authorized omission. Until this path is qualified,
deletion and the new mode remain disabled; continue portable plan/patch work.

Proposed bounds:160MiB archive bytes,16384 physical headers,64KiB local PAX,
4096 path bytes and32 path components. The existing128MiB workspace remains
unchanged. Capture is bounded in memory; never extract an untrusted archive onto
the host. Keep zero padding, two end blocks, checksum/size/format agreement,
canonical names, duplicate-member rejection and closed local-PAX rules. Reject
global/GNU/sparse/unknown extensions and contradictory physical/logical headers.
Only path and bounded timestamp PAX records may be admitted. Native Docker format
and these exact bounds need positive and negative acceptance before admission.
Resolve one-shot local PAX into exactly one canonical member before duplicate,
path-authority and parent checks; metadata-only headers cannot create presence.

Scratch HOME/TMPDIR and other unselected entries are consumed within those bounds
and never exported. A selected/new candidate must be a regular member, not a link,
special type or directory, and every ancestor of a present candidate must have
an explicit ordinary-directory member.
Reject links/special parents even if a candidate is absent. A missing parent
subtree requires independent proven-absence observations, not an empty archive.
An authorized
candidate's metadata and bytes must agree across physical and logical parsing.
An unselected entry never gains output authority merely by appearing in the tar.

## Review artifact

Emit a Git-compatible text patch, without applying it. Existing edits use the
same validated whole-file hunks. Creates/deletes use /dev/null and Git extended
headers so empty-file operations are representable. New files request ordinary
text mode100644. The owner plan explicitly accepts normalized100644 text-diff
headers, including deletion headers; these are a format convention, never an
observation or guard on the original's executable bits. V1/V2 snapshot content
cannot attest or constrain the owner's unselected host metadata. Deletion
permission binds selected path and baseline bytes, including empty content;
Git's warning about a different mode is not a refusal. The CLI/docs must disclose
this convention before use. Metadata changes/preservation, binary and link
changes remain unsupported. Never present inferred mode as an original-mode fact.

Keep distinct stream and PTY status semantics: permitted stream agent failure
may leave a validated review patch; every nonzero PTY client result refuses.
Guest completion remains unverified in PTY. Any restoration, export, validation,
context, plan/baseline revalidation or exact cleanup failure withholds all output.

## Acceptance for the complete increment

Independent early design review precedes product edits. Root implements the whole
owner-plan/stage/CLI/frozen-export flow, then requests bounded independent review.
Run all six actual native core suites with meaningful change-plan/patch controls.
Use actual AMD64 and ARM64 Docker sessions to create, edit, delete and test source,
including empty files and nested paths; apply the patch only to a separate
synthetic repository and prove originals unchanged. Preserve the old commands'
refusals and existing Docker/isolation/recovery/signal/PTY regressions.

Require positives for complete directory archive format and ordinary build caches;
negatives for partial/nonzero/oversized export, fake absence, unauthorized deletion,
undeclared creation gaining patch authority, links/parent aliases, PAX/duplicate/trailing framing attacks,
binary/size/path/case collisions, literal .anv values, changed plans/snapshots and
cleanup/cancellation. Fixture repair is not product restoration. Pin exact source,
runtime, image, tested binary recipe/digest, logs, patches and unrun membership.
Require actual socket-omission and unreadable/error controls, path-stat present/
absent/unknown/candidate/ancestor types, malformed/version/identity/header failures,
and archive/stat disagreement; a valid TAR is not an absence positive control.
Use the native candidate build recipe for the next real workflow so tested Linux
CLI bytes can also be compared to native candidate artifacts. No broader platform,
Podman, online, dependency/network or full-product gate advances from this phase.
