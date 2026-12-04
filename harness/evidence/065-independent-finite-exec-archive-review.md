# ANV finite exec/frozen archive implementation review

2026-12-02. Baseline 2a28ba1d37a3be42023974f222c7ce615d14cdd4. Reviewed working-tree
source was copied into /workspace/scratch/anv-finite-exec-archive-review-a3_t2lve/repo
before testing. The notified exec test-file correction, added exec route test
rows and native marker/docs files were then refreshed there. The exact tested
source hashes below match shared source after testing; those bytes are now
committed as ce230b8388d3cf8f907b2bc2bbce50981cbb2a0c. No production files were
edited by this reviewer.

## Outcome and scope

No confirmed defect was found in this bounded implementation review. This is
an internal finite byte-slice input/output capability, not production Work,
Trusted execution, recovery, V2 journal, borrowed IO, PTY, network/authentication,
VM/desktop or full-product certification. The early design constraints 063 remain
applicable to later integration. No critical/high finding was identified within
this bounded scope; absence of a finding is not proof of complete product safety.

Read source: podman_exec/archive, Linux frozen-file and refusing non-Linux stub,
operation enum/exchange additions and tests, actual synthetic acceptance/probe/
Python wiring, and shared framing composition. No daemon, listener, network,
privilege, real stdin or credential was accessed. Tests used in-memory transport,
new synthetic temporary files and local Go compilation only. No commits, pushes
or delegation. The newly introduced real-loopback execWire test was inspected
but deliberately excluded from this reviewer's no-network execution scope; an
independent memory-only counterpart checked its protocol assertions below.

## Exec authority, wire and outcomes

The new operation routes remain closed to full immutable container/session IDs,
with bounded JSON create/inspect and existing request-bound transport/current
service checks. Creation sets explicit nonroot user, false privileged/TTY,
approved /work directory and no additional environment. Actual environment and
cwd still require native acceptance because InspectExecSession does not expose
those fields.

execFinite marks replacement execution blocked before create and leaves it
blocked on unknown/incomplete creation/start/stream/status/postidentity failure.
Candidate IDs do not independently grant authority. Before start it matches ID,
container, exact ordered argv, user, privilege/TTY and stream configuration;
a never-started Running=false/ExitCode 0 state is not terminal. After acknowledged
101 and complete framed stream it waits for exact terminal CanRemove=true,
Running=false/Pid 0 status, verifies owned container and the same measured native
process identity, then releases the exec block. Proven code 0..124 returns a
terminal result; 125..255 returns refusal while preserving the known terminal
status. Current Work's failed-agent patch policy is not changed by this internal
result type. No fake exec.ExitError or stderr-prefix classification is used.

The owned socket carries the actual authenticated request. A retained bufio
reader preserves prefetched frames; the strict 101 schema is exactly the pinned
upstream 4.9.3 swapped Content-Type/Upgrade form. Header budget, three-second
handshake, session/context cancellation, no retries, explicit half-close, frame
reserved/channel/size/count/aggregate bounds and both-pump joining are present.
Unknown/truncated channels or payloads refuse. Stderr beginning "Error:" remains
ordinary data; completion instead requires bound session inspection. No caller
reader/writer/file is borrowed, closed or made nonblocking. Byte 0x10 is explicitly
unsupported to avoid the configured server detach prefix; captured input/output
have a 16MiB bound. Session duration is capped at one hour.

The finite helper does not yet implement common Work outcomes, user-facing live
streaming, full detach/control-byte input or terminal behavior. Actual transport
failure after start still needs the complete future Work cleanup/journal policy
before public admission. Present memory-wire cancellation tests are not actual
remote process-tree cancellation proof.

## Frozen selected-file provenance and framing composition

frozenFile validates owned resources and exact frozen kernel identity, opens the
independently named/validated tmpfs and retains another native PID/proc/cgroup
lifetime. nativeFrozenCandidate uses O_PATH plus openat2 BENEATH/NO_SYMLINKS/
NO_MAGICLINKS/NO_XDEV, rejects links/special files/extra link count and binds the
same filesystem. The caller then requires UID/GID 65534, nlink 1, size 0..1MiB and
no special mode bits. O_PATH metadata handles cannot read contents. The selected
archive remains bounded on the authenticated fixed GET route; source content
comes through that response, not a new host-content reader.

After parsing the exact basename/regular member it requires content size to
match the pinned inode. It rechecks held and named inode metadata (device/inode,
links, size, UID/GID/mode and mtime/ctime), named tmpfs identity, retained process
identity and a second frozen kernel/service measurement before returning bytes.
Both final and parent symlinks, hardlink aliases and crossing filesystems refuse.
The independent parent-directory replacement control used equal-sized identical
new bytes and still refused, demonstrating the named-path check beyond length.

Shared workFile/archive_framing operative hashes exactly match the prior
independently remediated review at:
/workspace/scratch/anv-archive-framing-implementation-review-2a28ba1.md.
Its historical F1–F3 remain resolved at those hashes; this review does not erase
the before-fix evidence or claim to repeat all of that other review's scratch
cases. The current product physical/PAX/footer/extension/link tests passed here.
An independent composition test confirms that a clean HTTP 200 transfer with both
TAR terminal blocks missing is rejected by workFile, while a complete selected
archive passes. No archive is extracted on the host.

Archive GET currently checks status, bounds, no content encoding and current
service identity but does not require a particular Content-Type; the unit wire
positive even uses application/json. Acceptance depends on the complete strict
TAR/body/provenance validation, not MIME authority. Do not describe strict archive
media validation as implemented. No resulting data-access or sandbox defect was
established. Non-Linux frozen path helpers explicitly refuse rather than emulate
openat2 or claim equivalent native enforcement.

The shared framing profile is intentionally conservative (USTAR plus at most
one bounded local permitted PAX extension). Actual Docker archives/Work behavior
must be rerun because that shared helper changed. Existing Docker V1 remains on
its prior command path and no Podman selector/Trusted interpretation is added.

## Acceptance and evidence wiring inspected

The actual opt-in lifecycle fixture now specifies 14 terminal exec observations:
three finite input sizes/environment/cwd checks, real code 1/124 and refused
125/126/127, seeded edit/test/subprocess loop, generated alias controls and a
missing binary. The frozen branch checks actual selected content, parent/leaf/
hardlink refusal, manually applicable stage patch and unchanged original/snapshot,
then exact container/volume cleanup. Observation classification now says
synthetic finite exec/archive; workspace_admission remains false. Python requires
an exact nine-name check set, all 14 terminal markers, false unresolved state and
its existing kernel/cleanup observations. The timeout increase covers this
larger opt-in test without redefining an actual failure as a pass.

The backendprobe additions consume only test-provided synthetic data inside the
owned container. They are not a public host stdin/credential probe. native_core
requires uncached named protocol PASS markers and the Linux-native metadata test
only on Linux; it explicitly separates parser/control proof from privileged
backend acceptance. Python AST checks and explicit optimized-mode refusal passed.

The implementer reports a matching-source native ARM64 backend pass at ce230b8;
this reviewer neither invoked nor independently attested that runtime job. At
report time AMD64 and changed Docker acceptance were reported pending. Those
actual-source results must be recorded separately before claims for both native
architectures or Docker compatibility. End-to-end public Work intake/export,
crash recovery, real online agents, PTY and VM/native platform matrix remain
mandatory outstanding product scopes.

## Actual isolated verification

Toolchain /workspace/scratch/toolchain/go/bin/go (version 1.27.4), native Linux amd64,
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off; all ANV_* fixture
environment variables removed. Command:

```
go test -race -count=1 -v ./internal/guard -run '^(TestPodmanExec(RequiresBoundTerminalState|FrameBoundsAndClosure|CancellationAndInputScope)|TestPodmanFiniteInputHalfCloseAndBlockedPumpCancellation|TestPodmanArchive.*|TestFrozen.*|TestWorkFile.*|TestPodmanOperation.*|TestPodmanDelayedCreateRemainsUnresolved|TestPodmanImageAndWorkspaceProfileVariants|TestReviewer.*)$'
```

PASS, exit 0, 1.279s; full command/output retained in component-tests.log. This
includes existing state/frame/cancellation/finite-half-close tests, memory-only
archive/operation controls, actual own-temp Linux path/alias controls and shared
framing tests. Three independent scratch tests passed:

- Memory-only coalesced upgrade+first stdout/stderr frame; wrong media, duplicate
  Upgrade, status 200, encoding, oversized header and truncated frame refuse,
  exactly one connection is selected and owned closure occurs.
- HTTP transfer composed with strict full/missing-footer selected-file parser.
- Named parent directory replacement with identical byte length/content refuses.

No ordinary TCP/Unix listener, actual service, image, real stdin or project was
used. Memory net.Pipe transports are synthetic protocol tests, not native backend
proof. No actual filesystem size/tmpfs ownership, peer authentication, freezing
or native exec status is claimed from these local controls. The observer's
native tests exercised only openat2/metadata/O_PATH on its own temporary files.
No broad suite was rerun that would invoke excluded loopback/runtime tests.

## Exact reviewed source SHA256

The source manifest is also source-hashes.json in the scratch evidence directory.
Files were compared to shared source after testing and remained identical.

```json
{
  "internal/guard/podman_exec.go": "a369bebe3b55b2939631982704b419e60e7c0fcb0858e44288249b6ec95f3ec7",
  "internal/guard/podman_exec_test.go": "57fc0f0e86c82970eff4062032fccdb443811891a6578f7d47c574d7ab790d74",
  "internal/guard/podman_archive.go": "09f64fae5981c9682e3c644263aa64be01493697013d8bf6845c276ff6751a3c",
  "internal/guard/podman_archive_test.go": "13028c8ea608eda7bd8867dd12e7049a49b5ee36e71a4cf4e44f0fddae417c17",
  "internal/guard/frozen_file_linux.go": "7b41e2a8ac715f3e803b70409529e570cdf804bee5b060461bab1e2403288f2c",
  "internal/guard/frozen_file_linux_test.go": "525d9267ab77d1a25b9157f6cd9a1b8e85d3958d194fe9b47f74113950cfae10",
  "internal/guard/frozen_file_other.go": "2139ea263bb076ab0c00966be674e782a8543da7cc56a86cdb13f69a9ba526f4",
  "internal/guard/podman_operations.go": "979d2fadd95a9d26b778a226c76c8fda2b0bc33c02761bf403fe530cb3395438",
  "internal/guard/podman_operations_test.go": "2de92a2fb33288e89c02e9d872ee6ce143e888aee2a0f0790ec865645f97b1ce",
  "internal/guard/podman_operations_acceptance_test.go": "dfc2204a98112aeb40e2e4704e9b4d7d6489a4418a4f38c322421148008218e5",
  "internal/guard/work.go": "e45c36fb72f1224f6cd058f01322c5296397eb807d49ad36c4326e99a3fcf0e6",
  "internal/guard/archive_framing.go": "26a8395c3e3361f805322efb3d49a9616a96681c8605fdb6b6407b7459c14269",
  "internal/guard/archive_framing_test.go": "4228f3f1007d668bc22c0ce23b8caddd19ae6045c745310984861f76bd0f04f8",
  "harness/backendprobe/main.go": "082d4adb693bb60e516f1180fb2ac5871604e14fb58798cdb186f339a3c95e12",
  "harness/podman_discovery.py": "94bc4e8a4bcd341efbeff0f2307458160f3c506119841cd0d6e969352c0c3e48",
  "harness/native_core.py": "8db766765f58e0bd9535207834e41507851fa13317aa0922df689c21f9335620",
  "docs/design/PODMAN_WORKSPACE.md": "aba636509aeaa085939647101279be1c0a1d77938af8f57820735ac5edf9e603"
}
```

Scratch-only independent test hashes:

```json
{
  "internal/guard/reviewer_frozen_linux_test.go": "a2a7b317e8854fc98ec12905d89290197380bc877ee566c6961025fcbb384cc5",
  "internal/guard/reviewer_finite_exec_test.go": "ecee5294bce55cdcac7896e959fdda44d262440f8b142a0a64a56e135f610a66"
}
```
