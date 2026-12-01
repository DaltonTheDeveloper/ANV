# Proposed cross-platform migration and trusted-native application protocols

Date: 2026-12-01 UTC.
Author: delegated automated security reviewer.
Design proposal only. No implementation or future-code certification is claimed.
This does not reduce the mandatory full-product completion contract.

## 1. Keep three roles and their authority separate

1. Agent sessions are always untrusted. Codex, Claude and generic agent profiles
   run only through the verified guard backend/VM, receive no project vault key,
   original dotenv, signing key, host repo/home/socket or project environment.
   Their separate limited provider authentication is not project authentication.
2. Trusted immutable-container execution keeps its existing exact-image/argv/
   selected-name/manifest/network approval and no writable AI source.
3. A new trusted-native application protocol is an owner operation, not an agent
   execution fallback. It receives only approved selected values after immutable
   application staging and separate owner approval. Never connect its stdin,
   output or control interface to an agent PTY.

Ordinary same-UID native execution makes that application part of the trusted
owner host. It does not technically isolate the application's file/process
access from owner data. If the specification requires even that application to
be unable to access the vault/parent process, a real native OS restriction must
enforce it; an environment allowlist or file hash alone cannot do so.

This distinction must appear in the public specification. A separately named
owner-host trust mode, if explicitly designed and signed, must not claim
network:none or vault inaccessibility, and cannot silently satisfy a stricter
sandbox gate. Missing VM/native enforcement is always a refusal, never a switch
to host execution.

## 2. Copy-only secure migration, including cross-filesystem inputs

Recommended owner command:

    anv migrate ORIGINAL_INPUT NEW_OWNER_PRIVATE_ROOT NEW_PUBLIC_ANV

It takes exactly the existing raw 32-byte random unlock key on bounded stdin,
without argv/environment key discovery. Original input bytes are never renamed,
unlinked, deleted, truncated or permission-repaired. This works across
filesystems because it copies and verifies; there is no EXDEV copy-and-unlink
fallback.

Migration is a new immutable private transaction containing:
- Canonical encrypted V2 vault data.
- An encrypted byte-exact archive of the raw input, including comments, quoting,
  BOM and CRLF. Use the existing AEAD primitive with a fresh nonce and distinct
  authenticated archive-format domain; do not reinterpret it as a V1/V2 vault.
- A fresh owner authority.
- Owner-private origin identities and transaction metadata.
- A final authenticated/signed completion record.

An encrypted raw archive avoids introducing another plaintext file into an
uncontrolled destination. The original host file still exists exactly as before.

### Migration sequence

1. Validate capabilities and input/output geometry before accepting sensitive
   data: native private filesystem support, new private destination outside every
   configured agent/source/bundle root, new public output, and controlled parents.
   Resolve Windows case/drive/reparse aliases and native file identity rather
   than relying only on a string prefix.
2. Open the original using no-follow/single-link regular-file APIs and bounded
   input. Pin its native identity (Unix device/inode or Windows volume/file ID),
   read one bounded byte snapshot, and parse that same snapshot with the common
   non-evaluating parser. Record its exact original digest privately.
3. Create the new owner-private root with native ACL/mode controls. Encrypt the
   exact raw snapshot and canonical parsed values separately; create files
   exclusively, never using plaintext shared-temp files.
4. Create the fresh authority and private metadata. Read back/authenticate both
   encrypted objects; require byte-exact raw recovery and exact canonical map
   agreement with the parsed snapshot. Synchronize files, the private directory
   and its naming parent within platform-specific documented guarantees.
5. Confirm the original pinned identity/content has not changed during the
   transaction. Windows can deny write/delete sharing while it is open; Unix
   should combine a pinned read snapshot with change detection. Do not promise
   protection against a hostile same-UID writer outside the threat model.
6. Create the inert .anv file exclusively. It contains only sorted
   NAME=anv://NAME references, with no authority paths, key material or raw-input
   digests. Publish the private completion record last.
7. Report only status and the requirement to launch agents through ANV's isolated
   source projection. No application or agent is auto-launched by migration.

There is no atomic commit spanning arbitrary input/private/public filesystems.
The protocol must expose pending/complete state honestly. Any failure preserves
the source and inspectable owner-private outputs. refs can repair a missing
public file after authentication. An incomplete authority is not silently
replaced or deleted; recover into another new generation/root as appropriate.

Raw archive backup/recovery must be specified explicitly. Existing vault-only
backup does not preserve raw comments/formatting by itself. A migration backup
may contain authenticated encrypted data objects and their integrity manifest,
but still must not copy unlock keys, signing authorities or consumed receipts.
Recovery uses a new key/fresh authority and revalidates the raw archive and map.

### Why retaining the host original is compatible with agent safety

ANV must enforce an agent source projection. The original host file remains
outside that projection; .gitignore or a promise that an agent will not read it
is not a boundary. Do not advertise this migration as making an already
unrestricted host agent safe.

Migration metadata should exclude:
- The entire private transaction/archive/vault root.
- Known original native identities and resolved paths, including unhidden names
  such as config.env rather than only .env.
- Exact known raw-original byte copies when an owner-private fingerprint policy
  can detect them without publishing secret-derived hashes.

Only explicitly reviewed files are copied into an agent snapshot. The backend
never mounts their host parent or repository. The exclusion policy is
owner-private and cannot be replaced by a project-provided authority/config.
No generic secret-discovery guarantee follows: an owner can still choose source
that contains an unrelated or transformed credential, so reviewed selection
remains necessary.

For WSL2, private roots and application bundles must live on supported
Linux-private storage; do not treat Windows-backed DrvFS chmod metadata as
host-identity privacy. Windows interoperability must not provide an escape from
a Linux native/agent policy.

### Migration acceptance on every native platform/architecture

- Raw LF/CRLF/BOM/comments/quotes/multiline inputs round-trip byte-exactly in the
  archive while the V2 value map matches documented parsing.
- Original bytes/identity remain unchanged after success, validation failure,
  wrong key, cancellation, disk-full and injected write/sync/publication failure.
- Real cross-filesystem copy succeeds without a source unlink/rename.
- Existing outputs, wrong owner/ACL, links, junctions, hardlinks, special files,
  case/alias collisions and overlapping agent/private roots refuse.
- Corrupt archive/map/metadata or a wrong key cannot publish a complete state.
- A readable synthetic original is the positive control; the actual agent cannot
  read it by direct path, file API, subprocess, link or VM-host alias afterward.
- An unhidden imported filename and a deliberately selected private-root path
  are refused by staging/projection.
- WSL2 tests include actual Windows host access and Linux-private versus DrvFS
  behavior; a generic Linux run is not WSL2 proof.

## 3. Immutable binary-capable application bundle

Do not reuse the text patch stage importer for native applications: a normal Go
or Windows executable is binary and commonly exceeds its 1 MiB/file bound.

Add a separate explicit-selection, binary-capable owner bundle importer with
documented bounded file count/size/total limits appropriate for real programs.
It must:
- Copy into a NEW owner-private root outside all agent roots.
- Reject links, reparse/ADS/device/traversal/alias ambiguity and overlapping
  private-vault/original roots.
- Include all non-OS executable code, scripts, DLLs/shared libraries, interpreter
  modules, plugin/update configuration and code-loading manifests.
- Strip privilege-adding file attributes/capabilities/setuid intent; never
  silently clear OS quarantine or weaken global OS security settings.
- Set code/data read-only within the applicable backend policy, hash copied
  bytes and metadata, and verify the complete copied manifest before approval.
- Treat trusted OS loader/system libraries as a clearly stated trusted base,
  rather than pretending a single executable hash covers an entire application.
- Forbid live source links, project cwd, automatic dependency installation,
  user-home plugins and self-update/code download in secret-bearing profiles.

A hash does not semantically classify an agent as a trusted application.
Registered application profiles and owner review must reject AI/agent/code-eval
roles that accept untrusted instructions or code. Do not implement this using a
basename blacklist. The agent launcher API must have no vault-key input route
and no host IPC bridge to this owner operation.

An owner may review an agent-produced patch and build a NEW immutable trusted
bundle afterward. Passing tests or an agent-authored manifest never constitutes
owner approval, and the live agent working copy is never injected.

## 4. Separate native approval domain and root binding

Do not weaken the existing container Plan validation by allowing image-less
paths in the same V1 protocol. Use a distinct canonical signed message, for
example ANV-NATIVE-APPROVAL-1, and a separate unforgeable verified type.

Bind at least:
- Protocol/runtime type and exact target OS/architecture (WSL2 identity as needed).
- Selected generation authority fingerprint and immutable vault ciphertext digest.
- Native bundle manifest digest and registered application/profile identity.
- Entrypoint relative to that bundle, its executable digest and machine type.
- Exact argv, working-directory policy and allowed immutable code/config roots.
- Sorted exact selected key names, with portable case-fold rules.
- Explicit network, process, stdin, output/artifact and timeout policies.
- Expiry, nonce and one-use receipt domain.

Private-root verification must compare the verified capability to the selected
root's actual authority/generation, not accept a previously verified capability
from another root. Rotation/recovery invalidates native signatures in the new
generation through the fresh authority; old copies are not claimed revoked.

The owner approves a retained digest only through the trusted owner channel.
The key stream and signing authority remain outside every agent environment.
A confirmation rendered inside untrusted PTY output is not that channel.

## 5. Native environment transport and execution

1. Verify signature, root/generation, bundle, target machine, expiry and required
   capabilities before preparing execution. Refuse stale or changed bytes.
2. Use a fresh owner-private transaction scratch directory with no project cwd,
   inherited home/config/plugin discovery or shared sockets.
3. Build the exact child environment with direct process APIs. No shell wrappers,
   secret argv, newline env-files or plaintext public temp files. Reject NUL and
   native size/case ambiguities. Preserve CR/LF/Unicode value bytes where the
   native API supports them, unlike Docker's current line-oriented transport.
4. Add only reviewed fixed OS/runtime variables. Derive required Windows system
   paths from native APIs, not project environment. Handle PATH/loader/config
   variables by an explicit application policy; never let selected data silently
   redirect code loading to an agent-writable location.
5. Consume the fresh authority-bound approval once before starting. A failed
   execution still consumes it. Recheck the deadline after preparation.
6. Launch with no agent input, no inherited authority/vault/unlock descriptors,
   stdout/stderr discarded and no secret-bearing artifact returned to the agent.
   Minimize key lifetime before the child starts without claiming perfect erasure.
7. Stop and reap the exact transaction on ordinary cancellation/expiry, then
   validate/clean or retain owner-private artifacts under an explicit policy.
   Never auto-export trusted secret-bearing output as an agent patch.

For explicit native-host trust mode, the application is part of the trusted host
and can potentially access same-owner files/processes. Do not claim those are
kernel-denied. A stricter application mode requires real OS enforcement below.

## 6. Platform enforcement and process lifecycle

| Platform | Required mechanisms and verification |
| --- | --- |
| Windows amd64/arm64 | Absolute lpApplicationName/direct Unicode environment; owner-private pinned bundle with write/delete sharing denied while verifying/launching; CreateProcess suspended; noninheritable Job Object with KILL_ON_JOB_CLOSE and no breakaway; assign before ResumeThread; actual PE machine check. Restricted token/AppContainer and native network restrictions if filesystem/network isolation is claimed. |
| macOS amd64/arm64 | Native descriptor/ACL checks and immutable bundle; direct exec with private cwd/environment; actual Mach-O machine and no translation. Native Seatbelt/OS restrictions must be tested if claiming filesystem/network denial; deprecated or unavailable APIs fail capability checks, never fall back silently. |
| Linux amd64/arm64 | Native descriptor-relative bundle opens and supported private filesystem; direct exec/pinned identity, no privilege gain, actual ELF machine. Namespaces/Landlock/seccomp and an externally controlled cgroup or equivalent are required for claims stronger than trusted-host execution. |
| WSL2 amd64/arm64 | Prove WSL2 kernel/host architecture, Linux-private storage and actual Linux candidate; prevent /init/Windows-executable interoperability from escaping an enforced Linux policy. Do not substitute a generic Linux container result. |

Windows loader/path details:
- Do not use PATH/App Paths/ShellExecute/PowerShell to choose the entrypoint.
- Keep explicit handles/file identities and protected parent roots; deny
  write/delete sharing on the verified image/dependencies where appropriate.
- Use a fresh private cwd and deterministic safe DLL/config search policy;
  disable current-directory/user-plugin/update surprises in the application
  profile. Bundle all non-OS code and verify it before launch.
- Build a Unicode environment block with case-insensitive uniqueness and explicit
  native limits; never concatenate values into the command line.
- Fail before ResumeThread if job assignment or required restrictions fail.
  Child handles must not expose the parent's key pipe, root handles or job handle.
- Test nested-job/capability failure, descendant creation, attempted breakaway,
  ordinary cancellation and supervisor death on the actual supported Windows
  versions. No default CREATE_BREAKAWAY fallback.

Unix process groups alone do not guarantee termination of arbitrary descendants
that call setsid/daemonize. Do not advertise full tree cleanup from killpg alone.
A subprocess-enabled policy needs a verified kernel/service mechanism tracking
and containing all descendants; Linux cgroup control is one route. On macOS the
actual supported mechanism and native tests must establish the claimed strength.

A separate single-process policy may forbid child creation using actual OS
restrictions while allowing threads, but it must be declared and tested. It
cannot substitute for a required subprocess-enabled product/agent gate. Agent
sessions still require their full subprocess/PTY workflow inside the guard.

Native network policy is also a real capability:
- Default/requested none must be enforced for the process and its descendants.
- Limited egress must use a verified OS/VM policy controlled outside the child,
  including IPv4/IPv6, DNS, local/metadata routes and VM-host aliases.
- An explicitly signed owner-host policy, if offered, states that native host
  networking is trusted/unconfined. It never satisfies none/limited assertions.
- No credential proxy or implicit online fallback is introduced.
- If an OS API, privilege, cgroup delegation, VM feature or test runner is absent,
  document the exact prerequisite and keep that required gate blocked.

## 7. Native approval and attack acceptance

Run these with real native candidates on each required OS/architecture; record
candidate/manifest/source/log digests and actual capability results.

- The trusted probe sees precisely the selected synthetic key and exact
  multiline/Unicode values; unselected keys, unlock key, authority paths and
  inherited project environment are absent from the supplied environment.
- Probe stdout/stderr deliberately contain a synthetic selected value, but the
  owner CLI exposes only status and returns no data/handle to the agent.
- Unsigned, wrong-authority, stale-generation, expired, replayed, wrong-machine,
  modified-executable/dependency/argv/cwd/network/process-policy plans refuse.
- A 16-way concurrent use allows exactly one attempt. Failure/cancellation
  consumes it. New-generation recovery rejects old native signatures.
- Replace/rename/link/reparse or mutate an executable/DLL/script after approval:
  refuse or execute exactly the pinned reviewed bytes, never the replacement.
- Untrusted config in cwd/HOME/PATH and loader variables cannot change code
  identity. Source updates after staging do not affect the private bundle.
- The agent cannot invoke the owner protocol, supply an alternate authority to
  access the real vault, inspect the native parent/child environment, read
  private roots or reach a native control channel.
- Native restricted modes prove actual private-path/network denial using readable/
  reachable positive controls. Host-trust mode states its different assumption
  and cannot be used to fake those assertions.
- Windows child/grandchild/breakaway and Unix daemon/session escape tests exercise
  the exact declared process policy. No PID-reuse/broad process kill recovery.
- Cancel after create but before resume/exec, during loading and while children
  run; inspect actual process/environment/resource removal and exact recovery.
- Missing capabilities fail before source/auth use and never downgrade a mode.
- Preserve original files through all fault cases and uninstall/install tests.

## 8. Completion implications

This proposal covers protocols for every required platform, not a Linux subset
release. It does not establish that any unimplemented native confinement,
migration, network or process-tree mechanism works. Real all-platform and online
Codex/Claude gates remain mandatory. Keep implementation status, exact external
prerequisites, prior independent review and final-code signoff distinct.
