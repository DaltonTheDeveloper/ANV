# ANV native kernel measurement: independent implementation review

2026-12-02. Initial design baseline c55adbe315f4581e097d05b30eae62717bc37581;
implementation snapshot HEAD 463b430825fb06eb26f29a2fb68a0c3f7204418a plus
uncommitted files identified by the SHA256 manifest below. Final component verification is complete for the exact final source hashes
below. C15 and C16 are remediated in this reviewed working-tree snapshot; actual
managed runtime qualification remains pending. No additional concrete issue was
found within this bounded review.

## Scope and authority

Read-only source review of kernel.go, kernel_linux.go/kernel_other.go, parser,
own-process and opt-in acceptance tests, exact-resource Podman GET wrappers,
extracted mount validator, managed discovery fixture and PODMAN_WORKSPACE.md.
All test changes were confined to an isolated snapshot in scratch. No product
edits, commits, pushes, credentials, project input, network, socket listener,
daemon, sudo, arbitrary target process or container-root/content reads. Local
native observations concern only this reviewer's own process as UID 1000 on Linux
amd64. No container isolation, Linux arm64, desktop/VM, online, Work, recovery or
full product certification is supplied.

## C15 — Medium: native process handles end before final authenticated inspection

In the initial implementation, measureKernel closes the target pidfd and proc
directory with deferred cleanup before kernelCheck performs the second
request-bound authenticated container inspection. That final step only reopens
a numeric PID and compares birth/cgroup. This does not implement the stated
continuous handle lifetime through the complete native/API consistency check.

Keep the pidfd and proc handle live until all final API/service/volume checks
finish and check liveness/birth/membership again using those pinned handles.
This is a source-established binding gap; no actual PID reuse was induced, and
no exploit or production exposure is claimed. The full known CID/cgroup and birth
comparisons already reduce risk, but do not substitute for retaining the handle.

## C16 — Medium: unknown native mountpoints are silently accepted

kernelMountsBound validates only / and /work and rejects /work descendants. It
ignores every other mountpoint. A correct root+/work fixture plus a writable
tmpfs at /unexpected or /etc/hostname is accepted. This cannot substantiate a
complete native unexpected-mount refusal assertion. The separate complete API
pre-start policy and capability restrictions remain necessary and are not
bypassed by this synthetic parser result.

The isolated reviewer regression requires refusal of those additional mounts;
it fails for /unexpected and /etc/hostname and passes for /work/shadow. Preserve
explicit legitimate proc/sys/dev and engine-generated mounts using a measured
schema (including RO engine /etc files), or narrow this primitive's assertion to
root+/work correspondence and retain full mount verification as a mandatory
pre-admission task. Do not claim this fixture as a live escape.

Reproduction is saved in internal/guard/reviewer_kernel_test.go under the
isolated snapshot. component-tests-before.log preserves exact results.

## Native volume ownership fact and revised boundary

The implementation agent reports that the first actual managed runs at 463b430
on both Linux architectures stopped at native volume metadata: the code required
a UID0 named volume parent, while pinned Podman4.9.3 creates that exact parent
UID/GID 65534 mode 0700. No kernel PASS is attributed to those failed runs.

The revised schema is reasonable with protected root-private UID0 profile/graph
ancestors, UID0 nonwritable graph/volumes, independent name/label/transaction,
exact UID/GID 65534 mode 0700 named parent and _data-only agent mount. The host
parent is unreachable through those private ancestors and is not passed to the
agent. Pin/open the parent natively, refuse links, compare native identity and
open _data through it; revalidate named data/API volume/mount correspondence
before success. Product code must not repair/chown the metadata. This is source
analysis of the proposed ownership rule, not proof of a completed actual run.

## Other observations

The new GET selectors admit only version/info, full 64-hex container JSON and
fresh 32-hex transaction volume JSON paths. They retain request-carrying Unix peer
validation, no ambient endpoint/proxy/redirect, bounded response/deadlines and
duplicate-key rejection. Synthetic invalid path cases never reach an injected
dialer; valid cases reach the in-memory refusal dialer once. No network was used.

The extracted validatePodmanMounts body preserves the existing exact mount
schema; it is not the full pre-start inspection. Native reads avoid process
environment/memory, target root and volume contents. Non-Linux collectors refuse.

The follow-up snapshot adds cgroup2 full-root/device mapping, exact known PID
membership before/after, domain type, cgroup.freeze versus events, /work shadow
mount refusal and post-read API/name/data checks. The docs correctly qualify
running measurements as sequential preflight snapshots and memory.max as charged
RAM rather than combined RAM+swap. These controls remain subordinate to the
actual full attack matrix and frozen export protocol.

## Actual reviewer tests and evidence

Snapshot: /workspace/scratch/anv-kernel-implementation-review-caqf2lzu/repo.
Toolchain: /workspace/scratch/toolchain/go/bin/go (version 1.27.4). Environment GOPROXY=off,
GOSUMDB=off, GOTOOLCHAIN=local, GOENV=off, GOWORK=off; ANV_* fixture flags removed.

- Initial targeted go test -race -count=1 -v ./internal/guard run passed kernel
  parser/own-process, live-state, historical identity-child checks; actual
  discovery test skipped because no capture was supplied.
- Combined component run used -run
  ^(TestKernel|TestPodmanLivePID|TestPodmanNativeCapturedProfiles|TestPodmanProfileRefusesMetadataFaults|TestPodmanVolumeRefusesHostOrForeignStorage|TestPodmanLiveCaptureRequiresExpectedIdentity|TestReviewer).
  Exit 1 solely for the two independent unexpected-mount refusal cases above;
  existing source tests and exact-resource path selection passed. Full command
  and output are retained in component-tests-before.log. No actual acceptance
  test or daemon fixture was selected.

Initial exact SHA256 hashes (source-hashes.json):

```json
{
  "internal/guard/kernel.go": "7fc20166648fedfb7a3368c20591c2f84c9f01328977d6ef63d191212e2e98c0",
  "internal/guard/kernel_linux.go": "78ba10a0f4df1da628be28577afe13be527c888999696b271902b4478e6ef4d3",
  "internal/guard/kernel_other.go": "829cf10edfff6749e5eb2307dfaf1d6c44e87e44526e27c62b8ac1dd2a79b7f1",
  "internal/guard/kernel_test.go": "f5befa751f55d80c6019d02f0352fced9ce92f3f8607e7d560d11e3997aa2d16",
  "internal/guard/kernel_linux_test.go": "6a9d96c84355e54495969851f3ca1d45a32bbcf1b3c770cf1bbed1a23f7e2f76",
  "internal/guard/kernel_acceptance_test.go": "374f383a0c8f03b516940ff6217076f2cde4382a2ed4158688bf1ccf66133771",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_api_linux.go": "ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30",
  "internal/guard/podman_profile.go": "722834aece365c7d55c1c91b58d5c0224a7ad3a94675ff24cba5983e0f46f690",
  "harness/podman_discovery.py": "77547a9b3f6b0ddba2142b792a6e0df691279e3ab9f8bcb8e3e2bd0421725a2b",
  "docs/design/PODMAN_WORKSPACE.md": "de186e598af9f3babf130587423a220b10e82c983772c2aca7d148406f21552f"
}
```

## Remaining evidence

Actual managed-service running/frozen/unfrozen/final-frozen positives and isolated
faults must pass on both Linux architectures after final fixes. A globally
permissive negative only reaches its first failed sensor; it does not separately
verify every status, namespace, mount and resource refusal. Desktop/VM protocols,
Work intake/exec/export, recovery, full online sessions and 80 product gates remain
separate pending requirements. Hosted results may be cited by the implementation
agent with source/run identity, never as this reviewer's execution.

## C15 source-remediation verification (intermediate working tree)

The next snapshot transfers pidfd, opened proc root and cgroup root into a
private kernelLifetime. Failure paths close it locally; success transfers it to
kernelCheck, which defers close through the final authenticated container and
volume reads. lifetime.current checks live pidfd, held proc birth/cgroup, known
PID membership and named cgroup native inode against the held root before
success. This addresses C15 by source inspection. It does not make sequential
measurements atomic and was not exercised against a daemon by this reviewer.

An isolated -race -count=1 component run after the transfer passed (exit0):
kernel parsers/own process, historical captured profiles, profile required-field
refusals, volume host/foreign storage refusals, historical/live identity fallback
regression and reviewer resource-path selector. Exact selected pattern/command
and output are in lifetime-component-tests.log. No arbitrary process or runtime
acceptance was selected. Intermediate hashes are lifetime-snapshot-hashes.json
in the snapshot directory.

The discovery Python file parses as Python syntax and its -O invocation with no
arguments explicitly refuses before argument parsing or process/path work. This
is an offline harness check only (harness-offline-check.log). C16 final source
and real schema qualification remain pending at this point.

## C16 intermediate incidental-schema verification

The next working-tree snapshot adds a closed incidental destination/type/flags
schema, duplicate mountpoint refusal and explicit separately described writable
kernel mounts. The independent /unexpected, /etc/hostname and /work/shadow
refusal fixture now passes. New schema source hashes are retained in
incidental-snapshot-hashes.json.

A related completeness regression remains in that intermediate snapshot:
mountinfo optional propagation fields are ignored. Adding shared:10, master:10
or propagate_from:10 before the separator of the correct /work fixture is
accepted, despite the independent API schema requiring rprivate. The reviewer
propagation refusal fixture fails for all three, with positive root/work
control unchanged. incidental-propagation-before.log preserves exact -race
command/output. This is included under C16, not asserted as a separate escape or
new production runtime. A measured private mount must reject nonprivate
propagation tags under the declared profile.

## Final remediation verification and exact source

C15 is resolved in the reviewed source by lifetime ownership transfer through
final authenticated inspection, with held proc/cgroup/pidfd checks and cleanup
on every observed return path. C16 is resolved in the reviewed source: closed
incidental mountpoint/type/flags schema, duplicate and /work-descendant refusal,
unknown/RO-host-file violations refused, all shared propagation tags refused,
and every optional propagation tag on /work refused. Known slave tags outside
/work remain an explicit supported profile assumption; they are not accepted
as private /work propagation. API/config/runtime provenance remains independent.

The same independent unexpected-destination and propagation fixtures that failed
in prior snapshots now pass. Final component command (offline environment as
above) was:

```
go test -race -count=1 -v ./internal/guard -run '^(TestKernel.*|TestPodmanLivePID.*|TestPodmanNativeCapturedProfiles|TestPodmanProfileRefusesMetadataFaults|TestPodmanVolumeRefusesHostOrForeignStorage|TestPodmanLiveCaptureRequiresExpectedIdentity|TestReviewer.*)$'
```

Exit 0, 1.786s. component-tests-final.log preserves all selected PASS markers and
full command. Final discovery AST/optimized-mode refusal also passes
(harness-offline-final.log). Exact source bytes were compared to the shared
repository after the tests and remained equal to this manifest. The final review
is pinned to these bytes on HEAD 463b430 plus working-tree changes; a later commit
with identical file bytes does not add runtime evidence.

```json
{
  "internal/guard/kernel.go": "b880d9d2b228a318fab35c0ba884b401e39d68b44b28255c4b451d2fa4c3d56f",
  "internal/guard/kernel_linux.go": "7d10f0278448b49ad30a96a2840bfccf6a474c70aeb1c5c350dd865a5018aaa1",
  "internal/guard/kernel_other.go": "81ebe0ea2160f8b5a5d19245d84002c5979b1746680e0d2a2018e2cf8dbc3542",
  "internal/guard/kernel_test.go": "7ac9fbc8b9d839f23355a09aa29949ed07b582486de3c214028d6cb8382d8018",
  "internal/guard/kernel_linux_test.go": "279f6978d5e4f39f63b409c222c6ea45b311863436c380948d8e42626a5325f8",
  "internal/guard/kernel_acceptance_test.go": "374f383a0c8f03b516940ff6217076f2cde4382a2ed4158688bf1ccf66133771",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_api_linux.go": "ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30",
  "internal/guard/podman_profile.go": "722834aece365c7d55c1c91b58d5c0224a7ad3a94675ff24cba5983e0f46f690",
  "harness/podman_discovery.py": "497287f6aaa8e4a212eca64a2dd48e861bcd9390a2d335e58b1a3c9bf197c3e6",
  "docs/design/PODMAN_WORKSPACE.md": "7b9b8b2fb8657107705bc06a8ecf0b5174f96939e8a740a7c055023c507be8ef"
}
```

Native failure provenance was also checked in the saved 055-first-kernel-amd64
and arm64 failure logs: the actual kernel acceptance stopped at
"native memory volume metadata". Those logs provide failed-run evidence; they
are not positive kernel qualification. No later runtime pass is claimed here.

No critical/high finding was identified within this bounded component review.
This does not certify the full product, future common Work/recovery integration,
other platforms/VMs or online agent authentication/network behavior. Full 80
completion gates and future actual acceptance requirements remain in force.

## Native observed-schema follow-up at 22d9ccc

Source 22d9ccccdc7808d51cc998c67669f8675514b3ee was reviewed using a separate
isolated archive at /workspace/scratch/anv-kernel-native-schema-review-coz_l26c.
No production edits, network, daemon, sudo or target-process collection was
performed. Original C15/C16 history and their verified fixes above remain intact.

The new /dev rule requires RO+nosuid rather than RW. Known null masks require
RO rather than relying on a nosuid flag absent from actual observed null binds.
Only the fixed additional /sys/dev/block mask is admitted, with the same RO
tmpfs root and exact 0k mask size as other approved empty masked directories.
Unknown destinations/duplicates, /work descendants/nonprivate propagation, RW
system/masked paths, wrong size/mode/flags and independent API provenance remain
subject to their prior refusal policy. This is an observed read-only schema
adjustment, not a writable fallback or admission of Podman Work. The current
RO null mask condition replaces a nosuid condition; it should not be described
as a strict syntactic subset of all previously accepted inputs.

Status parsing now returns only fixed field-specific diagnostic labels and
forwards those errors through measureKernel. Policy assertions are unchanged:
all four UID/GID values 65534, empty Groups, all five zero capability words,
NNP 1/Seccomp 2 and namespaced init PID. Missing/malformed/duplicate data still
refuse. The own-native-status test preserves actual local unrelated formatting
while substituting policy values: it proves parser compatibility only, not this
process or any container satisfying isolation policy. An independent synthetic
value-echo regression confirms malformed values are absent from errors.

Actual local component command (offline toolchain/environment as above):

```
go test -race -count=1 -v ./internal/guard -run '^(TestKernel.*|TestPodmanLivePID.*|TestReviewer.*)$'
```

Exit 0, 1.033s. tests.log retains the exact invocation and PASS markers. It includes
all kernel parsers, own-process controls, native status-format control, live-state
parsers, retained C15/C16 reviewer fixtures and independent curated-format replay.
For each architecture, replay used the nine recorded /dev/null/masked-directory
formats against a synthetic root+/work control. Recorded RO formats pass; RW
/dev, RW null and RW /sys/dev/block substitutions and nonzero mask size refuse.
This consumes historical redacted descriptors; it is not a live native run.
Python syntax and -O explicit refusal pass (harness-offline.log).

Both downloaded artifact ZIP SHA256 digests were independently recomputed:

- Artifact 15564597514: sha256:f1d15b8e72114185bc7360ccc87fa6cc28507db2df3b3824a394f501f0a8e62b; qualification_pass=false.
- Artifact 15563299795: sha256:134ec3dc37916dbdc26f2410c355ea4c446c008e932fef9100af99fcc824c2c7; qualification_pass=false.

Their backend-managed-out/discovery.json source is 8d0919de0e78dc8c0ae65316142bf85b5623184c.
The reports show protected root-owned graph/volumes, UID/GID 65534 mode 0700 exact
named parent and tmpfs_data mode 0700/UID/GID 65534, 32768*4096=128MiB. The code
advanced past volume metadata and then refused native UID/caps/NNP/seccomp.
These are failed qualification attempts; passing guest self-reports and partial
volume observations do not imply host kernel qualification. Later measurements,
frozen transitions and source/Work/recovery/VM/online admission remain unproven
by this review.

Fixture-only recommendation: the new Python diagnostic collector reopens a
fresh numeric PID from CLI inspect and reads status/cgroup/mountinfo through
pathnames without explicit read bounds. Keep that diagnostic tied to the exact
synthetic CID/birth/native proc handle, impose native size limits and suppress
all output until identity remains verified. No wrong-target read was observed,
and this recommendation does not describe the production pidfd-based collector.
The reviewed artifact descriptors are curated/redacted as intended.

Exact 22d9ccc source SHA256 manifest:

```json
{
  "internal/guard/kernel.go": "f58881c7f9f615173e6e3a5446613155dfc9af93d2734731657c2ed227c70775",
  "internal/guard/kernel_linux.go": "cc91693bcd70acf4071b72a15517ca84f25e3dc38b41b711e3fe12c305edf13a",
  "internal/guard/kernel_other.go": "81ebe0ea2160f8b5a5d19245d84002c5979b1746680e0d2a2018e2cf8dbc3542",
  "internal/guard/kernel_test.go": "8f7378af75a19c880e5eb968d66b64366d5ed7b3c42d41a2c2f5417dcccf7b48",
  "internal/guard/kernel_linux_test.go": "279f6978d5e4f39f63b409c222c6ea45b311863436c380948d8e42626a5325f8",
  "internal/guard/kernel_acceptance_test.go": "374f383a0c8f03b516940ff6217076f2cde4382a2ed4158688bf1ccf66133771",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_api_linux.go": "ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30",
  "internal/guard/podman_profile.go": "722834aece365c7d55c1c91b58d5c0224a7ad3a94675ff24cba5983e0f46f690",
  "harness/podman_discovery.py": "737a47540009e215ead928f16f72aad007ef8b1246a6bdc2482af515927c53df",
  "docs/design/PODMAN_WORKSPACE.md": "7b9b8b2fb8657107705bc06a8ecf0b5174f96939e8a740a7c055023c507be8ef",
  "internal/guard/kernel_status_native_test.go": "eeb7743936ed447c583d72c5f5b324d7706d8682ba9513e604bb2ebbfc8f9214"
}
```

## Redundant-primary group and bound diagnostics follow-up

Reviewed working-tree source over 22d9ccc, identified by the exact manifest below.
The revised native policy accepts an empty Groups list or exactly one literal
65534 after whitespace trimming. All four real/effective/saved/filesystem GIDs
are still independently required to be 65534 first. A redundant supplementary
entry matching the already-authorized primary/filesystem group adds no POSIX
group access authority. Every foreign, mixed, duplicate, missing or noncanonical
group representation refuses. Capability/UID/NNP/seccomp checks remain unchanged.
This helper is called by the internal Podman measurement; no Docker/default
guard call site uses kernelStatus. The docs now say no additional group authority
rather than claiming a literally empty native getgroups result.

The independent reviewer fixture was preserved unchanged between snapshots. At
22d9ccc it failed only its legitimate redundant-primary positives; after the
change both empty/primary positives and all negatives pass. Negatives include
zero/foreign/mixed/duplicate/noncanonical/missing groups and a mismatch in each
of the four primary GID slots. The final isolated offline command was:

```
go test -race -count=1 -v ./internal/guard -run '^(TestKernel.*|TestPodmanLivePID.*|TestReviewer.*)$'
```

Exit 0, 1.036s. Logs: group-before.log and group-diagnostic-tests.log in the existing
coz_l26c snapshot. C15/C16 regressions, native-status-format control, curated
mask replay and non-echo diagnostics continue to pass.

The previous fixture-only diagnostic recommendation is addressed: the embedded
collector holds pidfd plus a proc directory, opens fixed files FD-relative with
O_NOFOLLOW, bounds stat/cgroup/status/mountinfo, verifies exact CID cgroup leaf
before status/mount reads and checks live pidfd/stable birth/cgroup after.
Dedicated kernel_failed_host_fields is retained only after a second exact API
CID/PID/StartedAt agreement. The general command transcript can already contain
the inner-bound diagnostic output before that outer check; it is failed-run
diagnostic metadata, not a successful full outer attestation.

The exact embedded program was AST-parsed and exercised only against this
reviewer's own unprivileged native process with a deliberately wrong synthetic
CID. It read only stat and cgroup and refused before status/mountinfo/output.
Its read function was separately exercised on synthetic temporary regular files:
exact bound accepted, bound+1 refused, final symlink refused. No target process,
daemon, network, privileged action, process environment/memory or contents of
any project/volume were read. Saved derived results: diagnostic-own-negative.json
and diagnostic-bounds.json. This is negative/parser proof only; no successful
managed target diagnostic or runtime isolation is attested by this reviewer.

Third actual failure artifacts were independently digest-checked:

- Artifact 15566260182: sha256:3d740219c6e59f229bd7c679d0e7051e2eaba59758d7f969c95f2d793036cbbb; source 22d9ccc; qualification_pass=false.
- Artifact 15565037342: sha256:03562873f67e59ba185850d0a6bf6582b80b53351230deb09be94c6292c89be6; source 22d9ccc; qualification_pass=false.

Both approved status captures report Groups=65534, all UID/GID slots 65534, all
five capability words zero, NNP 1/seccomp 2, namespaced init and exact full-CID
cgroup leaf. These facts explain the prior Groups refusal; they do not convert
the prior failed job into a pass. Final new-source native running/frozen/resource
checks and future Work/recovery/platform/online gates remain pending.

Reviewed group/diagnostic source SHA256 manifest:

```json
{
  "internal/guard/kernel.go": "36665c8788719568b16d7eb05d2bdea238211c2fc81319135d1ebe30cddcb272",
  "internal/guard/kernel_linux.go": "cc91693bcd70acf4071b72a15517ca84f25e3dc38b41b711e3fe12c305edf13a",
  "internal/guard/kernel_other.go": "81ebe0ea2160f8b5a5d19245d84002c5979b1746680e0d2a2018e2cf8dbc3542",
  "internal/guard/kernel_test.go": "b5355e3dba77cca581a5ae5d4a6c92eecb25f1b36b9a6ec6a24f5e30c33d94ac",
  "internal/guard/kernel_linux_test.go": "279f6978d5e4f39f63b409c222c6ea45b311863436c380948d8e42626a5325f8",
  "internal/guard/kernel_acceptance_test.go": "374f383a0c8f03b516940ff6217076f2cde4382a2ed4158688bf1ccf66133771",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_api_linux.go": "ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30",
  "internal/guard/podman_profile.go": "722834aece365c7d55c1c91b58d5c0224a7ad3a94675ff24cba5983e0f46f690",
  "harness/podman_discovery.py": "007894e4774fe2a1700c64c835f2e5a149db824dddbdc7645a0a28c991d93ad0",
  "docs/design/PODMAN_WORKSPACE.md": "ef5e44f637812634dc11418e3440e9f862f98f062bef57b932ed17198d167248",
  "internal/guard/kernel_status_native_test.go": "eeb7743936ed447c583d72c5f5b324d7706d8682ba9513e604bb2ebbfc8f9214"
}
```

## Fourth actual attempt and narrow cleanup-bookkeeping correction

Both downloaded fourth managed-discovery artifacts were independently rehashed:

- Artifact 15566124141: sha256:3f38fbe0a02498c192f5c8ff42d0a407c4b4f42bef0582f0894042dc93b120eb.
- Artifact 15565617462: sha256:f246439451656a7fb66bffa0bba1f4f1974bd957735fb922eb14ec9d35bffc45.

Both identify source 14a29f51d5874b332c68c36320618b7b89d6568a and explicitly
qualification_pass=false. Their seven host observations comprise four positive
measurements (running/frozen/running/frozen) with all eight checks true and the
same native process identity, plus three expected negative controls (permissive,
observer namespace, actual volume mode). Workspace admission is false. Direct
frozen copy is verified; all capability flags except exact_fixture_cleanup are
true. No main error is recorded. The sole cleanup error is "cannot establish
container absence".

The command transcripts confirm the permissive control was intentionally
removed successfully by exact CID before writer freeze, then its still-tracked
generated name was later inspected during final cleanup. That generic inspect
returns 125/"no such object". The existing conservative absence test does not
recognize that result and records cleanup failure. These are partial native
positives inside failed overall qualification attempts, not retrospective passes
or this reviewer's runtime execution.

The sole new fixture change records CID->generated-name after validated create
output. After the intentional successful exact-CID removal it requires
container exists for that same CID to return exactly 1, then retires only its
exact mapped name. A present result 0 or engine/transport result 125 raises before
retiring the name. A removal error also leaves it tracked. It does not broaden
any stderr absence heuristic, perform name-based deletion, prune, change a
backend or alter product Go. Reviewed Go source hashes still match the previous
component verification. No new concrete issue was identified in this narrow
bookkeeping change.

Offline control-flow verification used the exact AST-extracted call/pod/create
functions and retirement statements with an in-memory command-result provider;
no CLI client, daemon, socket or privileged process was executed. Successful
removal+exists 1 retires only the control name while preserving the writer name.
exists 0, exists 125 (even with "no such object" text) and rm 125 all fail and retain
tracking. Python AST and explicit -O refusal also pass. These are bookkeeping
unit checks, not substitutes for actual native cleanup proof.

Evidence directory: /workspace/scratch/anv-kernel-cleanup-review-nzuq9q2i.
artifact-summary.json retains derived artifact checks; bookkeeping-tests.json
retains four control outcomes; optimized-refusal.log and exact extracted source
statements are preserved. The tested harness bytes were rehashed against the
shared repository after testing and remain identical:

```json
{
  "harness/podman_discovery.py": "2be054a374765ced7806eebdd4c1a6de126bbeb0eb66d0fb36b5157d4c6c08c4"
}
```

A full actual new-source run including managed cleanup and service lifecycle is
still required before the new fixture qualifies. Product Podman Work/recovery,
VM/desktop platforms, online sessions and the full completion contract remain
separate pending gates; this review supplies no release certification.
