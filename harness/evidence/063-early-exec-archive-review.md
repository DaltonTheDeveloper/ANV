# ANV exec/archive/borrowed-input early design review

2026-12-02. ANV baseline b28f95a55224684819b9eb9b9aef229a4b9c7d79 on the existing
feat/anv-v0.1-verification branch. Design and source analysis only. Exec/archive
and common Work admission are proposed, not implemented or certified here.
The existing source-free lifecycle review 059, failure 060 and later native/core/
Docker evidence remain separate. The implementation agent reports later b28 CI
passes; this reviewer did not execute or independently attest those jobs.

Read-only review of AGENTS, PLANS, PODMAN_WORKSPACE, current operations/Work/
backend/Trusted routes and relevant cached Podman 4.9.3 bindings, handlers and
runtime code. No product edits, delegation, commits, pushes, daemon, socket,
network, privilege, inherited stdin contents, arbitrary process descriptor or
real credential access. Native synthetic probes used only newly created pipes
and regular temporary files owned by this reviewer. Cached upstream source is
not an attestation of the actual distro binary; actual pinned-service wire
observations remain required.

## E1. Preserve authority and distinguish execution outcomes

Carry one selected client/service/provision/attempt/CID/image/volume/transaction
explicitly through input, exec, archive, independent-background cleanup and
future journal/recovery. No ctx.Value selector, ambient endpoint, name-based
execution, backend switch, Podman CLI fallback, image pull or host path mount.
The owner vault/key, original dotenv and project credentials remain outside the
agent and every request/stream. This first phase receives only selected approved
nonsecret text; separate limited agent authentication is future work.

Replace the Work command result with a closed backend-neutral outcome that
separates a proven terminal agent exit from transport/protocol/cancellation/
unknown mutation. Do not manufacture exec.ExitError, default a missing exit code
to zero, recognize arbitrary errors by an ExitCode method, or classify stderr
text as status. Docker's adapter should preserve its actual exec.Cmd behavior.
Keep current policy: only a proven agent exit 0 is success; 1..124 can preserve a
reviewed patch; 125/126/127, signals and other statuses remain failure without
patch until explicitly redesigned. Podman's own runtime error codes 125..127
support retaining this distinction. Copy-in/helper operations require zero.

Keep Docker V1 Trusted secret-bearing create/stdin/env-file behavior and signed
plan interpretation Docker-only. A narrow workspace-command abstraction or
separate typed workspace facade is preferable to admitting arbitrary CLI flags
through a generic Podman implementation. Require Docker V1/Work regression
coverage when changing the shared interface; an internal direct-Podman primitive
is not production backend admission.

## E2. Exec create, inspect and start are separate authorities

Use closed versioned Libpod routes: POST containers/FULL_CID/exec ->201 and
bounded ID JSON; GET exec/EXEC_ID/json ->200; POST exec/EXEC_ID/start with the
reviewed attached-start body. Validate exact actual ID grammar before routing,
all required field types and duplicates; match ID and ContainerID independently
against the receipt/owned immutable CID before start and after completion.

Construct a bounded fixed create body: explicit user 65534:65534, privileged=false,
TTY=false initially, absolute validated argv, WorkingDir=/work, exact approved
stream booleans and no ambient Env. The preexisting container environment must
already be the exact clean Work environment. The cached InspectExecSession
reports stream flags, ID/ContainerID, Running/Pid/CanRemove/ExitCode and
ProcessConfig entrypoint/arguments/user/privileged/tty. It does NOT report Env
or WorkingDir. Do not invent readback assertions for absent fields: bind their
trusted request construction and verify actual getcwd/environment in acceptance.

Running=false/ExitCode 0 alone is not completion: a never-started session also
has those values. Require acknowledged start/stream establishment and the exact
terminal stopped schema, including CanRemove=true and Pid 0, with all identity/
process fields unchanged. Inspect can race stream completion, so use bounded
terminal-state waiting; a missing/auto-removed/foreign session is unresolved,
not a successful zero exit. Upstream auto-removes sessions after its exit delay.

Create/start errors after a request may have reached the service are ambiguous.
Retain the candidate receipt without granting authority; never automatically
retry create/start or execute a replacement command. Closing the client stream
does not prove termination. Reconcile/stop only the same owned container under
an independent bounded context; detached children require whole-container
cleanup. Unknown/changed service or incomplete cleanup retains private records
and blocks completion. No arbitrary host PID signalling.

## E3. Authenticate and frame the actual upgraded connection

The connection carrying the start/upgrade request must come from a.dial with its
request-bound peer/provision/attempt checks. Use fresh retained connections, no
proxy/redirect/compression/retry/ambient transport. Bound request/header/error
bodies and the handshake separately from the command's full lifetime: the10 s
control-operation timeout cannot silently become the coding session duration.

Cached v4.9.3 has a concrete wire quirk: libpod/util.go writeHijackHeader's 101
format orders Content-Type then Upgrade, but supplies (proto,header). An
Upgrade:tcp request therefore formats Content-Type:tcp and
Upgrade:application/vnd.docker.multiplexed-stream for non-TTY Libpod>=4.7.
Its non-upgrade 200 branch formats the normal media type. A synthetic test of the
exact cached fmt literal confirmed those values. Qualify the actual pinned
distro service's status/headers in both native fixtures. Accept only explicitly
reviewed observed schema; do not accept arbitrary200/101 responses or weaken
endpoint authentication to work around this quirk.

Preserve bytes prefetched while parsing HTTP headers. Consume the upgraded
read/write response body, or retain one explicit buffered reader on the same
connection; reading the raw captured socket after http.Transport parses headers
can lose the first frame already buffered. Retain the actual Unix connection
only for owned close/half-close as appropriate, never open a second stream socket.

For non-TTY: enforce 8-byte header, channel policy, three reserved zero bytes,
big-endian length bounds, bounded incremental payload writes and context checks.
Reject partial headers/payloads, overflow, unknown channels, duplicate/conflicting
HTTP headers and unqualified media/encoding. Do not allocate an announced
untrusted 4 GiB frame. Bound retained output and any total-output policy; streaming
a bounded chunk need not retain an entire command transcript. Empty frames need
bounded progress/cancellation behavior. Channel 0 echo is not automatically
ordinary stdout; qualify or reject it. Channel 3 is fatal if supported. Crucially,
upstream hijackWriteError emits runtime errors on ordinary channel 2; parsing an
"Error:" prefix cannot distinguish service failure from agent stderr.

Clean EOF at a frame boundary is only stream closure. Require the bound terminal
ExecInspect and current service/owned-container checks before exporting a patch.
A valid failed-agent exit does not rescue malformed/truncated/cancelled IO.
TTY raw streams, resizing, signals and terminal restoration are a later distinct
protocol and remain mandatory product scope.

Upstream also strips explicit empty DetachKeys in ExecCreateHandler, then
ExecContainerHTTP uses config.DefaultDetachKeys for nil. Empty JSON does not
prove server-side escape processing disabled. Require exact control-byte and
split-boundary round trips before claiming byte-preserving stdin. An initial
restricted text stream must explicitly reject unsupported escape sequences;
never silently rewrite/drop input or call a detached stream a completed command.

## E4. Borrowed stdin: safe limited Linux primitive, not portable support

The proposed independent proc-FD reopen can avoid sharing status flags for some
Linux file types, but is not safe as an unrestricted io.Reader adapter:

- Never call borrowed File.Fd(): Go can itself clear O_NONBLOCK and disable
  deadline behavior. Use SyscallConn.Control, with open/fstat/identity checks
  inside the protected callback so ordinary Go Close cannot recycle the FD.
- Verify actual procfs/self PID mapping; derive only the known borrowed numeric
  descriptor, not a user-supplied proc path. Follow only that intentionally
  selected proc magic link. Compare native device/inode/type and access mode;
  reject write-only/O_PATH, directories, sockets and unknown character devices.
- Whitelist actually qualified pollable FIFO/TTY cases. O_NOCTTY prevents
  controlling-terminal acquisition, not terminal-mode changes; do not modify
  shared termios in this first non-PTY scope. Validate owned runtime-poller/
  deadline support before spawning a pump. No dup/F_DUPFD fallback: duplicated
  descriptors share open-file-description flags.
- Reopened regular files start at offset 0, unlike the borrowed current position.
  They can replay a consumed prefix and do not support reliable poller deadlines;
  O_NONBLOCK does not make ordinary filesystem IO cancellable. Initially use
  caller-owned finite memory input, or a separately specified bounded file-input
  contract. Do not silently treat a reopened regular file as the same stream.
- Owned-close on context cancellation must interrupt the owned read and join all
  pumps before return. Keep the borrowed file open, its flags/termios unchanged
  and its lifetime valid; concurrent external reads/raw close/reuse are outside
  a safe borrowing contract. EOF half-closes stdin while output continues;
  cancellation closes owned connection/input and reconciles the container.
- Arbitrary blocking io.Reader and output io.Writer values cannot promise prompt
  cancellation. Output needs equivalent ownership/pollability or an explicit
  cooperative bounded-sink contract; closing the network does not interrupt a
  goroutine already blocked writing to an unrelated borrowed sink.

Actual local Linux amd64/Go 1.27.4 synthetic probes confirmed: File.Fd cleared a
new pipe's nonblock flag; regular proc reopen replayed a consumed prefix and
rejected read deadlines; a write-only pipe descriptor could be reopened readable.
The SyscallConn-based nonblocking pipe reopen preserved borrowed flags/identity,
owned-close woke its read and the original remained usable. No inherited stdin
or arbitrary descriptor was accessed. Native macOS/Windows require their own
cancelable handle/terminal designs and actual tests; /proc/self/fd is no portable
implementation, and WSL2/PTY/full online gates cannot be credited from this probe.

## E5. Frozen archive protocol and current-helper limitations

Before any archive request, verify the same owned CID/image/volume/service,
live PID/birth/cgroup, exact tmpfs and completed whole-cgroup freezing. Keep those
bindings through all selected files and recheck frozen state afterward. Use only
closed GET containers/FULL_CID/archive with url.Values path=/work/VALID_SELECTED;
no wildcard, rename, follow flag, directory traversal, host extraction, source
host bind, live copy fallback or unfreeze merely to run an export helper.

Bound HTTP headers/stat metadata and uncompressed archive bytes, reject content
encoding/oversize/partial IO, validate exact selected member name/type/content
length and total selected-byte limits. Parse into memory; never extract untrusted
tar onto the owner filesystem. Retain existing selected regular-text-only patch
semantics; no implicit new/deleted/binary/executable-mode support.

The cached archive handler commits HTTP 200 before copyFunc and only logs later
copy errors. Therefore status and clean HTTP EOF alone do not prove copy success.
Require complete explicitly bounded tar framing including terminal zero blocks,
exact member/body bounds and refusal of extra nonzero data, links, special files
and unsupported extended/sparse/path metadata. The copied current workFile probe
accepted a valid single-file tar after both 512-byte end blocks (1024 bytes total) were removed.
Its Go tar.Reader EOF check is not a strict tar-completeness proof. The complete
file bytes in that probe were still present; no truncated payload was accepted
or host exposure demonstrated. Strengthening shared framing needs independent
truncation/PAX/trailing regressions and preserved actual Docker archive behavior.

A regular output tar header also does not prove the original selected path had
no symlinked parent or hardlink alias. Cached paused-container resolvePath uses
SecureJoin before stat/copy, which can resolve links before metadata is returned;
HEAD/linkTarget cannot simply be assumed to provide lstat/no-follow proof.
linkTarget is populated for regular files too. Qualify actual backend final and
parent-link/hardlink cases. Require descriptor-relative no-symlink/no-magic-link
metadata checks rooted at the already pinned approved tmpfs FD on native Linux,
or another independently qualified trusted frozen-volume helper protocol. Do not
relax the boundary merely because archive headers look regular. VM equivalents
need explicit in-VM trusted measurement, not an invented local host path.

Current impact is limited by the existing no-owner-secrets/no-host-project-mount
boundary: these helper/provenance limitations do not establish access to an owner
vault, key, original dotenv or host credentials. They can misdescribe selected
path provenance or an incomplete archive transfer and become more serious if
future limited-agent auth is placed on an exportable volume. Keep auth outside
exportable selection and prove alias refusal before that integration. b28's
source-free lifecycle admits no archive or project input; this review does not
certify archive completeness or mark a new Podman Work path implemented.

## E6. Required tests before admission

Use independently recorded CID/execID/volume/service identity and positive
controls. Protocol tests must cover split/coalesced headers+first frames,
wrong 101/media/upgrade, reserved/channel/length faults, partial header/body,
stream 2 service error, zero-length floods, empty stdin/half-close, output failure,
wrong exec/container/user/TTY/argv, missing terminal fields, early EOF, genuine
exits 1/124 versus 125/126/127, missing binary and cancellation while pumps block.
Record actual fixed create/env/workdir behavior; inspect does not expose all of it.

Archive tests must include full/empty files, exact byte caps, missing footer/body,
PAX/GNU/sparse/trailing/duplicate/special/link records, selected-parent aliases,
hardlinks, unknown destinations and frozen-state/identity/service replacement.
Native actual tests must exercise input/edit/subprocess/failed-agent patch,
stream cancellation and exact complete cleanup on both Linux architectures.
Preserve Docker V1 and Work results. Only then integrate the common Work/journal
path and separately qualify recovery. Full PTY, VM/WSL2, macOS/Windows, dependency
installation, broader patches and real online Codex/Claude/generic profiles remain
mandatory; none is completed by this design or its copied synthetic tests.

## Reproducible reviewer evidence and exact source hashes

Evidence directory: /workspace/scratch/anv-exec-archive-design-review-e5r1432t.
Go executable: /workspace/scratch/toolchain/go/bin/go (1.27.4). From /workspace/ANV:

```
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off /workspace/scratch/toolchain/go/bin/go run /workspace/scratch/anv-exec-archive-design-review-e5r1432t/stdin_owned_probes.go
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off /workspace/scratch/toolchain/go/bin/go run /workspace/scratch/anv-exec-archive-design-review-e5r1432t/archive_footer_probe.go
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off /workspace/scratch/toolchain/go/bin/go run /workspace/scratch/anv-exec-archive-design-review-e5r1432t/upstream_header_probe.go
```

All exit 0. probe-results.json records the derived results; stdin_owned_probes.log
retains its actual output. Header testing evaluates the cached formatter literal
in memory; it does not attest a running distribution service. Archive testing
copies only workFile into a scratch program. No acceptance workflow was run.
Review scope includes relevant portions of the following exact files, not every
unrelated implementation in each full file. SHA256 manifest also resides at
source-hashes.json (manifest SHA256 b69d142ce85359705a4a0051cc3f7354c2256cc43096c848349d436ba6cfe4f9):

```json
{
  "ANV:AGENTS.md": "779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795",
  "ANV:PLANS.md": "d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e",
  "ANV:docs/design/PODMAN_WORKSPACE.md": "9bbe7bdd20dd25f8c6dd411c33a4bcc353cde7c03d54159ae237551e136061d5",
  "ANV:internal/guard/podman_operations.go": "c3e9e22e10fddc40b72bf98eff8808fda99a41a249715d80a02d483c9a106326",
  "ANV:internal/guard/work.go": "53ab13df9afffa1065e5f3e5e9b30a3b6d01df440144809fed2649afd3a041ae",
  "ANV:internal/guard/backend.go": "5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030",
  "ANV:internal/guard/guard.go": "285ba6fdceed52fc3aec8a7da1f7b3119e9c30146930a5dd2a4101ae853d2aa4",
  "ANV:internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "ANV:internal/guard/work_test.go": "af49fc1dd0f8bbf89bb98fa8f91b220b84bf1b7fad75ec83cb5072a17f4daca5",
  "ANV:internal/stage/stage.go": "933f221fed9fc2c7560d946cb7fbdecd40d048f40cd07ec44cfac6124015dbf4",
  "Podman 4.9.3:pkg/bindings/containers/exec.go": "c4b14ec8eeca92daf3fe2708fdcaf0a4226fbcfa44ace1a314da662c209af93a",
  "Podman 4.9.3:pkg/bindings/containers/archive.go": "88d286ed091fcd7c44c4af24501f7ed8db661242f460b51eb01d52598d723c09",
  "Podman 4.9.3:pkg/bindings/containers/attach.go": "7b2471897fbd46a839b22070aa948ece443a47a5781064f54b5a28a3ebc17043",
  "Podman 4.9.3:pkg/api/handlers/compat/exec.go": "8df13ca5c9661a891ff564be0474ceecba76116bcbc748b8371aae09e64cb16a",
  "Podman 4.9.3:pkg/api/handlers/compat/containers_archive.go": "cc479232d66c76464df2b1d4f7a116f3aa5aa116c747dd2a337f5ee48a541b3a",
  "Podman 4.9.3:pkg/api/handlers/types.go": "c37affc0ad9dbd2eb06a4b02d74dbd500ccefec9f257b0d642b05a3a21dbf152",
  "Podman 4.9.3:pkg/api/server/register_exec.go": "63da8452a2e9196bc171b2085e6b71e1458fb89e90610d90543765a8dcebd50d",
  "Podman 4.9.3:pkg/api/server/register_archive.go": "4318c81ef9f4f982e8436cec54d24bce897f952fb114fface52aafcdf5fb2a4d",
  "Podman 4.9.3:libpod/container_exec.go": "8abc266e7978101c97d5042a59598173a44c4ec99e6dc73444f5c75b173d3fe7",
  "Podman 4.9.3:libpod/oci_conmon_exec_common.go": "c21ee2339bfd5c60f1685995e60ca773c1312b8fcf81710e2ae72e6094508ccd",
  "Podman 4.9.3:libpod/oci_conmon_common.go": "7f8eb731cda172c57b6ddefbe6e359a8beb26733d0cf61c11278a4147e27b94b",
  "Podman 4.9.3:libpod/oci_conmon_attach_common.go": "3cb7ad1fae16aa577e5ba4f0d2b8d96beaa439504bb9b5960b299238e513be30",
  "Podman 4.9.3:libpod/util.go": "08356c9d26ae3efdceaac70286925fd0cef2af7e51ce36650ca7c7fda1e09b69",
  "Podman 4.9.3:libpod/define/container_inspect.go": "a9ebee4a83b24d7a1d69a081c8c86ee69e175d3236c9890f84882c77b24a9f67",
  "Podman 4.9.3:libpod/define/exec_codes.go": "d3ba4bdb291bd21d036e3b264fb29babd37bc5cdc47416997edc50c0cbe3aa85",
  "Podman 4.9.3:libpod/define/fileinfo.go": "5603dfbbe4c832d08557ff720c5aa2a4b9e68e49a53e470f2a3bda1203838112",
  "Podman 4.9.3:libpod/container_copy_common.go": "36c62404fdd67adfebc86521adcc65e99fc9b1f17bfb57ce934e284f22693544",
  "Podman 4.9.3:libpod/container_copy_linux.go": "8af5ff3708f464129576336648ee4cf15c3726f93f05f467d211cf56547c9bc6",
  "Podman 4.9.3:libpod/container_stat_common.go": "cf5ea8245457dc9401c145f878faf0913c207fe4bbb3e13263cdfa7b82af1606",
  "Podman 4.9.3:libpod/container_stat_linux.go": "796525def1afc21ec5e041773c0561e919b219ab2d27760e9b8ba8594f8eca7f",
  "Podman 4.9.3:libpod/container_path_resolution.go": "f66ec395ff0917fb2db812fd9d940984991a7e25cd08e818c26257c60071bdc2",
  "Podman 4.9.3:pkg/copy/fileinfo.go": "ce97d613d066ba0cca8dcc7602e6836ffce246ce316238e82e3bf85b7fb5d7c2",
  "Podman 4.9.3:pkg/domain/infra/abi/archive.go": "8e8601fc5db727e6c61f9693b6d5ae031ed5cf7b25e2d73defd91d9ad3077fdf",
  "Go 1.27.4:src/os/file.go": "d77653afbcbec5256b56aee25dce3df3ed001f964c9b245b848a5d378884bcb3",
  "Go 1.27.4:src/os/file_unix.go": "877dd004355c475e8805b5700061604558422da057037556e0cf6edeb36ab7ec"
}
```

During review PODMAN_WORKSPACE.md received a status-only update recording the
implementation agent's separate 061/062 native lifecycle/artifact evidence. That
diff was read and its final exact hash is included above. No reviewed production
Go source changed. This review does not independently attest those CI jobs.
