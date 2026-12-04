# Verification addendum: completion fixes and in-progress securefs

Date: 2026-12-01 UTC.
Reviewer: separate delegated automated security-review agent.
Original report remains unchanged at /workspace/scratch/anv-cross-platform-review.md.
This is a separate verification addendum, not final independent review approval.

## Exact scope and method

Gate fixes were tested from a clean temporary shared clone checked out at
7c6fbe7840ae9952c37ae64bd7d983995af67e6c. The clone was disposable; production
files and repository evidence were not modified. Invalid metadata fixtures were
clearly labelled synthetic validator tests, never recorded as native proof.
PYTHONDONTWRITEBYTECODE=1 prevented generated caches in the main repository.

Also statically reviewed uncommitted internal/securefs Windows, Darwin and Unix
adapters and their integration into CLI/vault/stage/guard. These are evolving
working-tree files, not a reviewed final commit. Reviewed helper hashes:

- fs_windows.go: f2a30c24e50660c51dc9ffceccc05d1df9d43379e3499aced4c41ba4705c46a7
- acl_darwin.go: 4854188b6521cf7ce4fd4c049fef1bd137ac78be1ee64b2ed798e9c7d280e9b1
- fs_unix.go: 1ed71d98101b2bf16e20df33d91d9245a8845eb45e66bf0f4bcf87d08bbcec60
- fs.go: bfd3985c0e337e430d10b9e70de5409a60b10b7c2825853028078141e445dac3

No native Windows/macOS execution, effective foreign-user access test or WSL2
storage test was performed by this reviewer. Compilation is not native proof.

## Gate fixes verified at 7c6fbe7

The five committed checker unit tests pass (exit 0). Independent negative
fixtures yielded these actual results under ordinary, nonoptimized Python:

| Fixture | Result |
| --- | --- |
| native or online gate relabelled documentation/all | refused: AssertionError |
| mandatory attack assertion list emptied | refused: AssertionError |
| source_commit forty zeros (nonexistent Git object) | refused: CalledProcessError |
| old existing application source with its real old tree digest | refused: AssertionError |
| malformed image ID | refused: AssertionError |

F1's original gate-kind/platform and attack-list bypasses are remediated in the
ordinary interpreter path. F2's nonexistent/committed-stale source and malformed
image-identity aspects are also remediated: Git objects must exist and selected
current application/security/build tree digests must match. Schema now requires
runner identity, correctly scoped backend/profile and a repository CI-run URL.

The source-path list deliberately permits unrelated documentation descendants,
which is appropriate. Source inclusion/invalidation must expand when new native,
backend, agent, network, installer or packaging paths are introduced.

## Remaining observed checker issues

### Optimization bypass — Medium, residual mandatory-gate validation weakness

Validation still uses Python assert statements. Python -O or PYTHONOPTIMIZE
removes them, including gate identity, fixed assertions, native/provider checks,
source-tree equality and log-digest verification. The independent relabelled
invalid fixture was refused in normal mode but:

    python3 -O harness/completion.py --require-complete

returned 0 and printed "All 80 mandatory product gates have evidence".

This does not compromise the runtime sandbox. It means a mandatory release gate
can silently stop validating under a valid interpreter configuration. Reject
optimized mode immediately using an explicit if-not-__debug__ refusal, or replace
assert-based input validation with explicit checked exceptions/returns. Add a
subprocess regression for both -O and PYTHONOPTIMIZE, requiring a nonzero refusal.

### Dirty-tree evidence accepted at 7c6fbe7 — Medium, known pending follow-up

With source_commit/current HEAD and a matching committed tree digest, adding a
new untracked relevant internal/*.go source still returned complete. The checker
uses committed Git trees and does not inspect working-tree modifications/new
files. Parent already identified and is implementing dirty-tree invalidation.

Require clean relevant application/security/build paths, including staged and
untracked source, before accepting pass evidence. Add negative regressions for
tracked unstaged, staged and untracked relevant changes, plus a documentation-only
change control that remains valid when appropriate. Do not count the proposed
fix as verified by this addendum; its scope is 7c6fbe7.

### Native evidence record remains incomplete

A deliberately synthetic fixture with correct current source/tree and formatted
CI URL, native_execution=true, arbitrary runner_identity and a matching local log
still passes without observed host OS/architecture/kernel, actual execution
method, candidate binary digest or artifact relationship. This is not a claim
that any metadata validator can infer true native/provider execution from text.
It identifies the remaining schema/provenance work needed before recording real
pass gates.

Require the complete native record and bind assertions/commands to the actual
candidate and immutable runner/run/job logs. Online evidence must identify its
actual CLI/provider interaction without logging credentials. A boolean and a
well-formed URL alone cannot replace operator/CI provenance review. Final
independent review must evaluate those actual records rather than accepting a
self-labelled pass.

## Static assessment of the in-progress securefs design

### Windows direction is sound, but native behavior remains unverified

The new adapter avoids the dangerous mode-check/no-op approach. It uses:
- NtCreateFile relative to the pinned directory handle.
- OBJ_DONT_REPARSE plus FILE_OPEN_REPARSE_POINT and post-open handle metadata.
- Exclusive FILE_CREATE, protected owner/SYSTEM/local-admin DACL at creation.
- Explicit current owner SID, protected non-null DACL and only permitted ACE SIDs.
- Disk/non-directory/single-link checks, device/ADS/traversal/name restrictions.
- Fail-closed existing Unix Docker executable selection on native Windows.

The permitted SYSTEM/local administrators represent trusted OS administrators,
consistent with the existing trusted-host model; this exception must remain
explicit. Private application data must not be exposed to another ordinary user
or inherited broad group merely because the current process is administrator.

I did not establish a new Critical/High runtime exploit in this code by source
inspection. That is not certification. NT object-manager relative-open semantics,
Go handle wrapping, DACL creation/query and actual second-user access must be
verified on native amd64 and arm64 Windows.

Durability statement is appropriately narrow: exclusive Windows writes use
FILE_WRITE_THROUGH and File.Sync/FlushFileBuffers; SyncDirectory does not claim a
portable POSIX directory fsync. Keep Windows metadata power-loss guarantees
separate, and test create/recovery failure states rather than asserting
unmeasured physical durability.

### Darwin ACL refusal needs descriptor-level native controls

Refusing all extended ACLs is a conservative privacy policy. Newly-created empty
private directories may have inherited ACLs removed; existing owner storage is
validated without silently changing its ACL. That distinction is appropriate.

The ACL probe is indirect: /bin/ls -ldeL /dev/fd/3, inheriting the actual pinned
file descriptor, fixed locale/PATH, and accepting only one output line. Native
tests must demonstrate that this invocation queries the target descriptor's ACL
for both files and directories, rather than the descriptor filesystem entry or
an unsupported ACL query whose omission still produces exit 0. When ACL status
cannot be established, it must refuse. A direct native descriptor ACL API would
avoid output-format/query-omission ambiguity if feasible.

The new directory ACL test is useful but does not cover file ACLs or query
failure. Assert that mode bits still deny group/other after installing the test
ACL; otherwise a mode-bit rejection could masquerade as successful extended ACL
detection. No native Darwin ACL behavior is certified here.

### WSL2 needs a filesystem boundary, not just a Linux build

On WSL2, Unix mode metadata on a Windows-backed DrvFS/NTFS mount is not by itself
proof of owner-only Windows ACL access. Native WSL2 must distinguish supported
Linux-private storage from Windows shared paths and either verify the host ACL
or refuse private vault creation/open there. Record ext4 and DrvFS mount options
and actual host-user access controls. WSL1 or a generic Linux container does not
satisfy this gate.

## Meaningful native tests before enabling platform claims

Windows amd64 AND arm64:
1. Create private directory and secret-bearing synthetic owner files. Verify
   protected DACL and current owner SID, then attempt read/write as an actual
   distinct non-admin identity; prove the same identity can read a deliberately
   permissive positive-control fixture.
2. Add Everyone/Users/Authenticated Users/foreign-user allow ACEs to directory
   and file; require privacy refusal. Cover inherited/unprotected, null DACL,
   empty DACL, wrong owner, and unexpected ACE types. Preserve safe failure.
3. Exercise final and intermediate symlinks, directory junctions, NTFS hardlinks,
   ADS, UNC/drive-relative/device names, case/trailing-dot-space aliases and
   unsupported filesystem/query errors. Verify no outside target is opened or
   modified. A missing symlink privilege is a recorded native prerequisite, not
   a silently skipped acceptance result.
4. Exercise concurrent exclusive creates, ordinary file I/O, reopened file
   privacy, wrong-key/tamper/replay tests and interrupted create/sync/recovery.
5. Execute the actual target candidate, not only a test binary, and record its
   SHA256, target architecture and environment.

Darwin amd64 AND arm64:
1. Native private creation/read positive control with no ACL; actual file and
   directory ACL-negative cases despite retained 0600/0700 mode.
2. Explicit foreign allow ACL and inherited ACL cases, plus an ACL/query-error
   condition: require fail-closed behavior. Confirm /dev/fd descriptor probing
   observes a renamed-but-open file/directory's ACL, not an unrelated path.
3. A distinct ordinary local identity must read the permissive control and fail
   to read private fixture data. Keep all fixtures synthetic.
4. Existing unsafe directories/files must not be auto-chmod'd into acceptance.
   Newly-created empty storage may be made private before use; preserve originals.
5. Run all core/vault/stage tests and actual candidate smoke with exact native
   architecture assertions; macOS core success is not Podman/VM guard proof.

WSL2 amd64 AND arm64:
1. Assert actual WSL2 kernel, Windows host and architecture.
2. Test private Linux filesystem versus DrvFS/NTFS host-backed paths using actual
   host Windows identities and ACLs; unsupported storage must refuse before data.
3. Preserve the same link, environment, token and native backend isolation probes.
   Rootless engine/freezer availability must be measured independently.

## Disposition

At 7c6fbe7, the original F1 bypasses and committed-source portion of F2 are
substantively fixed in normal Python. Optimization and dirty-tree bypasses remain
observed; native record/provenance schema still needs completion before real pass
gates are recorded. The parent is already addressing dirty-tree invalidation.
All 80 real product gates remain incomplete/BLOCKED.

The securefs implementation direction preserves the security boundary and avoids
a false Windows mode-only port, but this is static early review of uncommitted
files. Require actual native tests and subsequent exact-source review. No final
review pass, merge authorization or publication authorization is granted.
