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
UID/GID65534 mode0700. No kernel PASS is attributed to those failed runs.

The revised schema is reasonable with protected root-private UID0 profile/graph
ancestors, UID0 nonwritable graph/volumes, independent name/label/transaction,
exact UID/GID65534 mode0700 named parent and _data-only agent mount. The host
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
