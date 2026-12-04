# ANV early independent security and completion-contract review

Date: 2026-12-01 (UTC).
Reviewer: delegated security-review agent, separate from the implementation agent.
This is read-only automated review, not a human audit or final-code certification.
Production code was not edited and no repository commit was made by this reviewer.

## Scope

Application baseline: 1267840ef9e55346ef42eb28856d4089ed101124 (application paths
match 44f6f90). Also reviewed the new mandatory completion contract/checker at
4a67ed3 before platform implementation. The reviewed baseline has the narrow
Linux/offline workflow documented in evidence 013–017; the expanded platform,
Podman, online-agent, PTY, migration, rotation, backup/recovery and native-injection
features are not implemented at that baseline. Design hazards below are
requirements for future implementation, not invented exploitable flaws in code
that does not exist.

Read AGENTS.md, HANDOFF.md, PLANS.md, release gates, design documents, production
parser/vault/approval/stage/guard/CLI code, relevant tests, CI/build tooling, the
isolation/workspace/signal harness and historical evidence 001–017. Old review
013 and its signal-cleanup and directory-sync fixes are preserved. Earlier review
must not be described as a review of future code.

## Outcome

The expanded product is BLOCKED. The parent's new 80-gate contract correctly
requires all eight native/WSL2 platform combinations, both backends, Codex/Claude/
generic profiles, six artifacts, final independent review and product docs.
There is no basis for a smaller-subset completion claim.

Two Medium findings in the new metadata checker should be corrected before it
can be relied on as a mandatory release gate. No new Critical/High runtime
exploit was established in the old documented Linux/offline boundary. This
bounded review does not prove absence of flaws.

### F1 — Medium: gate identity and required attack set are mutable without validation

Location: harness/completion.py check(), contract schema at 4a67ed3.

The checker verifies the set of gate IDs, but does not derive and enforce each
gate's kind/platform/backend/profile from that ID. Relabeling a native Windows
or real-online gate to kind=documentation and platform=all skips its native,
backend, attack and authenticated-provider checks while leaving its mandatory ID
unchanged. The contract's required_attack_assertions can also be emptied; there
is no fixed minimum assertion set in the checker.

Reproduced safely in temporary scratch fixtures, without changing repository
files or submitting fabricated evidence. check(require_complete=True) returned
0 and printed "All 80 mandatory product gates have evidence" in both cases:
(a) all gates relabelled documentation/all with native_execution=false and
actual_provider_interaction=false; (b) original kinds/platforms retained but
required_attack_assertions=[] and every evidence assertions=[].

This does not bypass the runtime sandbox. It weakens the user's mandatory
completion contract against incorrect metadata edits and can produce a false
completion decision.

Required remediation:
- Derive exact kind, platform, backend and profile from fixed gate-ID grammar.
  Reject disagreement or unknown/missing fields; require a typed schema.
- Enforce a fixed minimum mandatory attack assertion set, not just equality
  against a freely edited JSON list. Additional assertions may be added.
- Reject malformed/non-list requirements/commands/assertions and unknown
  statuses/types. Keep every required platform/backend/profile ID immutable.
- Add negative tests for relabelled gate fields, removed attack assertions,
  missing/misidentified native platforms, fake online profile kinds and duplicated
  or missing gates. These tests validate the gate, not native isolation.

### F2 — Medium: promised source freshness and provenance are not enforced

Location: harness/completion.py check(), evidence_rules at 4a67ed3.

Any 40 hexadecimal characters satisfy source_commit; the checker does not verify
that the commit exists, that relevant current code matches it, or that a newer
relevant change invalidates that gate. run_url and image_id merely need nonempty
strings, while native_execution and actual_provider_interaction are unverified
declarations. A log digest establishes local log-byte consistency, not its
relationship to a native runner, image, candidate binary or source.

Reproduced in a temporary scratch fixture: every gate kept its original
kind/platform, but evidence source_commit was forty zeros, image_id was
"synthetic-fixture", run_url was "synthetic-fixture-not-a-CI-run", and the one
hashed log explicitly said it was not native/provider evidence. Supplying the
self-declared required assertions and true flags made require_complete return 0.
No such fixture was recorded as actual project evidence.

A checker cannot manufacture native proof or cryptographically prove arbitrary
operator assertions. It can and should reject nonexistent/stale source and
malformed provenance, require the actual runner/candidate records and preserve
their trust basis.

Required remediation:
- Pin existing source commit plus relevant application/security/build path tree
  or file digests per gate. Compare those paths to the current candidate. A
  documentation-only descendant need not invalidate unchanged application proof.
- Enforce immutable image-ID and candidate-binary digest syntax; verify recorded
  artifact/checksum/source relationships rather than just accepting truthy fields.
- Require runner OS/architecture/kernel, native execution method and CI or
  owner-controlled native runner identity, tool/backend/profile versions, exact
  candidate digest, full invoked test-driver commands and assertion results.
  WSL2 must identify its actual WSL2 kernel and Windows host/native architecture.
- Retain immutable origin/run/job/log provenance from the legitimate native or
  self-hosted runner. Do not equate a local boolean with independent attestation.
- Final review evidence must name the exact final source, report path/digest,
  findings/remediation/retest records and reviewer identity/scope; no unresolved
  Critical/High findings may be hidden by a plain "pass" status.
- Add tests for nonexistent commit, relevant source modification, malformed image
  digest, mismatched candidate digest and absent native/provider metadata.

## Reproductions and actual measured results

All runtime fixtures were synthetic. No real project credential, host account
secret or live provider token was retrieved.

1. Native Windows compile failure at the application baseline:

    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 /workspace/scratch/toolchain/go/bin/go build -trimpath -o /workspace/scratch/anv-review-windows-amd64.exe ./cmd/anv

Exit 1:
- internal/stage: syscall.O_NOFOLLOW and syscall.Stat_t undefined.
- internal/vault: syscall.Stat_t and syscall.O_NOFOLLOW undefined.
- internal/guard: syscall.Stat_t undefined.

This is a functional/platform blocker, not evidence that Windows was run or that
the old Linux implementation has an exploitable Windows runtime flaw. Replacing
these checks with no-op/mode-only Windows stubs would create a security regression.

2. Baseline synthetic CLI import compatibility controls:
- literal LF NAME=value: exit 0; original unchanged.
- CRLF records: exit 1; original unchanged.
- double-quoted common value: exit 1; original unchanged.
- export NAME=value: exit 1; original unchanged.

The strict parser was intentionally narrow. These failures now block the common
dotenv requirement; they are not hidden under a "supported" label.

3. /workspace/scratch/toolchain/go/bin/go test -race
   ./internal/guard ./internal/stage ./internal/vault ./internal/approval
   ./internal/dotenv: exit 0; Go reported cached results.

These are unit/race checks, not a new real-container run or native Windows/macOS
proof. Existing hosted isolation results remain historical evidence 016–017.
I did not rerun unavailable native OS/VM/provider profiles or fabricate proof.

4. The three isolated completion-checker fixtures printed:

    nonexistent-source accepted=True All 80 mandatory product gates have evidence
    gate-kind-platform-bypass accepted=True All 80 mandatory product gates have evidence
    removed-attacks accepted=True All 80 mandatory product gates have evidence

Reproduce the checker tests without touching the repo: import
harness/completion.py with importlib.util; deep-copy COMPLETION_CONTRACT.json and
RELEASE_GATE.json into a TemporaryDirectory; point the imported module's ROOT to
that temporary directory; create an explicitly synthetic fixture log and its
SHA256; fill gate evidence using the modifications above; call
check(require_complete=True). The initial real contract must stay pending/BLOCKED.
These are deliberately invalid metadata controls, never native acceptance logs.

## Mandatory security requirements before expanded implementation is enabled

### Native storage, permissions and names

- Implement platform-native ownership/privacy checks. On Windows validate the
  opened object's owner SID and DACL, reject NULL/permissive/inherited foreign
  access, and create owner-private objects atomically. Unix mode bits on Windows
  are insufficient. Test with a second real OS identity and positive access
  control rather than only inspecting an ACL string.
- macOS extended ACL allow entries can invalidate a mode-only privacy assumption.
  Native macOS must test explicit other-user access/traverse/write ACEs despite
  mode 0700/0600. Validate effective ACL privacy or fail closed for unsupported
  ACLs. This reviewer did not natively reproduce macOS ACL behavior here; it is
  an explicitly unverified security gate, not a claimed confirmed exploit.
- Reject or safely handle reparse points, junctions, symlinks, hardlinks, device
  paths, ADS, drive-relative/UNC forms, trailing dot/space and reserved Windows
  device names. Validate opened-handle metadata, not only a pre-open path.
- Detect platform case-fold/path-alias collisions. API_KEY and api_key are
  distinct Unix names but collide in native Windows environments; never silently
  select an unapproved value. Case-colliding paths must not overwrite each other.
- Exercise ACL inheritance, race-safe create-only writes, file/directory durability,
  read-only/unwritable destinations, wrong owner and ambiguous filesystems on the
  actual target. Do not claim physical power-loss proof from ordinary fsync tests.

### Common dotenv and environment injection

- Support a documented common syntax without shell evaluation, command
  substitution or host-environment interpolation. Define quote/escape/comment/
  CRLF/BOM/multiline/duplicate semantics explicitly. Keep parsing bounded and
  errors free of input values.
- Preserve public .anv as exactly inert sorted references. A more permissive
  import parser must not loosen canonical public-reference validation.
- Current Docker delivery uses newline-delimited --env-file and refuses CR/LF.
  Removing that refusal after accepting multiline values would allow one value
  to synthesize extra environment records. Add a lossless, NUL-refusing transport
  or explicitly keep this path unavailable until it exists; never shell-quote
  arbitrary secrets into a command string.
- Native trusted-app injection must use direct process APIs, an explicit child
  environment and portable case rules, never shell interpolation, secret argv
  or a plaintext host env file. Avoid inherited loader/plugin configuration.
- Preserve owner authorization outside the agent. A native executable path alone
  is not equivalent to an immutable reviewed image: bind executable/application
  identity, reviewed code/dependencies, argv, selected names, working directory,
  policy and freshness. Never inject project values into an agent-editable
  script, workspace, plugin tree or command string.

### Migration, rotation, backup and recovery

- Preserve original bytes and permissions under an owner-only location outside
  every agent view. Retaining a plaintext original in an unrestricted host-agent
  session cannot be advertised as protection; the actual agent must stay inside
  the isolated view. Never auto-delete originals or silently follow links.
- Migration must authenticate and verify the encrypted destination before
  reporting success or changing public references. Inject failure at each write/
  fsync/rename step and preserve an inspectable recovery state without plaintext
  temporary files in repositories or shared temp directories.
- Rotation requires fresh authenticated encryption and a transaction/generation
  model: interruption must leave a recoverable old or new authenticated state.
  A signed plan must not unknowingly authorize a different vault/application
  generation after rotation.
- Backups must remain authenticated/encrypted and owner-private; recovery must
  verify the recovered data before enabling use. A lost random key is not
  recoverable without an independently provisioned recovery mechanism.
- Restoring old backups must not restore the ability to replay a consumed
  approval. Test outstanding-plan invalidation, authority/generation changes,
  receipts and rollback explicitly. Prefer recovery into a new authority or an
  equally explicit monotonic anti-replay design.
- Keep cloud/account services optional and absent from core recovery requirements.

### Docker, Podman and desktop-OS VM equivalence

- The backend interface must represent capabilities and inspect effective policy,
  not translate Docker argument strings and declare Podman equivalent.
- Keep a trusted explicit client/endpoint/config and sanitized environment; do
  not inherit arbitrary Docker/Podman contexts, SSH agents, registry auth,
  credential helpers, proxies, user containers.conf or host provider-token files.
- Test the actual macOS/Windows Podman machine/VM and free Docker-compatible
  engine path natively. Inventory VM settings and shared host paths; verify none
  is reachable from agent code. A trusted VM/daemon is part of the stated
  boundary, and host/VM/container layers must not be confused in reports.
- Require effective seccomp, non-root/no capabilities/NNP, read-only root, private
  PID/IPC/UTS/mount/network namespaces, no host source/home/.git/vault/socket
  exposure, bounded resources and an actual working freezer before intake.
- Preserve fixed-memory workspace semantics or explicitly specify/review a new
  equally isolated storage backend. Do not silently fall back to owner-path binds,
  disk-backed volumes, privileged mode, mutable images or live export.
- Capability absence fails before source/auth intake. Test stopped/stale VM,
  wrong/foreign endpoint, malicious image defaults, daemon disconnect and delayed
  create completion. Recovery may target only exact proven transaction resources,
  never a broad prune. Keep the known supervisor-crash/orphan limit truthful.

### Online agents, limited authentication and networking

- Codex and Claude completion require the actual pinned CLI performing an
  authenticated provider task that creates/deletes/edits and runs real tests.
  Generic tools or fake provider responses do not satisfy those gates.
- Dedicated limited agent-provider authentication is distinct from project
  credentials. Agent code can necessarily read/use its own token. Do not claim
  that token is hidden from an agent that controls the process environment/files.
  Use dedicated, scoped, budget-limited test credentials without host login-cache,
  vault, home, SSH-agent, keychain or socket mounts.
- Do not dynamically search/import real host credentials. Provisioned test auth,
  service access and usage are exact external prerequisites if unavailable.
  Synthetic project secrets are required even when the online test uses a real
  limited provider credential. Do not put credential contents in evidence.
- ANV itself can be account-free/cloud-independent. Optional real online model
  profiles depend on their providers; docs must state this without weakening the
  local core requirement.
- Default network stays none. Explicit online/dependency policies must describe
  exactly what they authorize and be enforced outside agent control for every
  process/protocol. Merely naming a domain or setting an env proxy is not an
  enforcement boundary, and a credential proxy is forbidden.
- Probe direct-IP/IPv4/IPv6, alternate DNS, DNS rebinding, redirects, UDP/QUIC and
  private/loopback/link-local/cloud-metadata/VM-host routes as applicable. Use
  reachable positive controls. Installing dependencies must not require container
  root or host/cache/socket mounts; untrusted lifecycle scripts stay sandboxed.

### PTY, subprocesses and full patch export

- Use real Unix PTY and Windows console/ConPTY plumbing where advertised. Test
  isatty, resize, input modes, subprocesses, Ctrl+C/EOF, stopped/disconnected host,
  process groups and detached children. Container/VM processes must not outlive
  an ordinary cancelled session; no source/auth/token records remain afterward.
- Never treat untrusted terminal output as an owner approval channel. Approval
  content and status must come from a separate trusted interface; terminal escape
  sequences/transcripts must not spoof the signed plan or persist auth values.
- File-creation/deletion permission must be part of the retained reviewed scope.
  Enumerate/freeze a consistent tree, bound file count/size/total bytes, and
  validate every path/type before producing any patch. Reject symlink/junction/
  hardlink/device/sparse-archive traversal and case/normalization aliases.
- Compute patches from validated bytes; do not accept an agent-authored patch as
  trusted input. Use explicit null-device headers only for validated additions/
  deletions. Never automatically apply. Test that the exported patch applies
  only to its retained base and cannot target owner-private/outside paths.
- Preserve final .anv inertness even when arbitrary new files or ordinary hidden
  project files become supported. Never infer that selected arbitrary source is
  automatically credential-free.

## Required native evidence record

For each platform/backend/profile gate, retain source and relevant tree digests;
candidate SHA256; native host OS/architecture/kernel and actual execution method;
WSL2 and VM/engine metadata where applicable; reviewed immutable image ID; CLI
versions; provider/model authentication outcome without values; exact driver
commands/exit results; all positive and negative assertion results; lifecycle/
recovery outcome; runner/run/job identity; raw log digest and durable log origin.
Six binary build outputs and checksum equality alone are not six native results.

Native attack tests must include actual direct reads, printenv, language env/file
APIs, subprocesses, links, process inspection, sandbox tampering, unauthorized
secret-bearing execution and attempted network leakage. A refusal only counts
when the corresponding synthetic positive control proves the probe can observe
the secret/path/network in an intentionally permissive fixture.

## Reviewer disposition and remaining prerequisite types

1. Fix F1/F2 validator gaps; preserve the new full-scope BLOCKED classification.
2. Implement and natively verify secure-filesystem/platform work, then re-review
   changed code. This report does not sign off code written after the named scope.
3. Continue feasible implementation/testing without pretending missing hardware,
   VM privileges or provider auth exist. Native runners, working freezer/VM
   privileges and dedicated limited online authentication are real prerequisites,
   not reasons to weaken the runtime.
4. Perform an independent final-source review after implementation and
   remediation. Keep exact old and new review provenance separate.
5. No merge, package publication, external post or release is authorized.
