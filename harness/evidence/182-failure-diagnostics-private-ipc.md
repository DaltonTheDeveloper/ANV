# 182: bounded failure hints and private Homebrew IPC

Pulled first, read handoff/final report/release gate and updated the mandatory
contract before editing. Same branch/draft PR #2; no merge/publication/force push.
Full cross-platform release BLOCKED/all80 aggregate gates pending; goal active.

## Actual failures retained

The newer31a Podman AMD64 job144762846308 again passes wrong-binding, source-free
check and bad-local-plan, then full Work exceeds300s. The original ZIP passes
API digest/size, bounded regular inventory/EOF, source/driver and complete-tree
checks. Cause remains unknown. No timer, guard, recovery/cleanup authority, case
or acceptance criterion is relaxed. The earlier ARM64 positive is not substituted
for this missing AMD64 acceptance.

Both first688 Homebrew jobs reach brew install, then fail EPERM binding their own
Unix socket inside the fixture's temporary tree. Their original command receipts
also establish that the earlier loopback/startup/denial and recognized configuration
steps completed. No successful installation or corrected-policy behavior follows.
Warnings about unrelated tools/taps do not establish the failing bind's cause.
[Original artifact pins](182-original-artifact-pins.json) retain source/full-tree,
API/byte links and selected original command/checkpoint bytes. Complete large
Homebrew binary ZIPs remain in Actions/local scratch rather than the repo.

## Read-only failure diagnostics, not evidence for actions

On acceptance failure only, snapshots before/after the existing owned peer shutdown
observe original-ID private state/private directory descriptors. Only fixed native
journal names and fixed peer stats are considered. Directory/file no-follow,
owner/private mode, regular/single-link, native stat consistency and finite EOF
checks apply. Limits are8 directory entries,256 file entries,20KiB per journal and
2MiB total actual read bytes including refused reads and peer stats. Only sizes,
hashes, canonical names/nonces, allowlisted kind hints and closed typed matching-
binary peer counters/outcomes can appear. Unknown content/error details are not
rendered. No keys/config/source/output/process/engine reads or native actions.

Every hint remains qualification-false, quiescence-unproven and non-authoritative.
Observer exceptions return generic unavailable data, preserving the original
failure. No hash chain, absence, cleanup, liveness or native acceptance is inferred.
Successful report schema/validation and all300s/other bounds remain unchanged.

[Early review](182-early-review.md), [original implementation findings](182-review-original.md)
and [final bounded five-source review](182-review.md) preserve two real defects:
fdopen could leak its newly opened FD on failure, and failed post-read validations
were not charged to the global byte counter. Raw descriptors now close in finally;
every os.read is charged immediately and stats shares that budget. Original-root
identity checks and renamed-root controls are explicit. Six actual private-file
control groups pass0.040s; the independent snapshot passes0.070s. No actual native
failure capture or historical timeout diagnosis has yet run with these hints.

## Fixture-only macOS IPC correction

The fixed SBPL still denies network operations, with a path-scoped exception only
for the newly created canonical private temporary tree. It uses a separate -D path
parameter, never interpolated policy. Native identity/owner/mode/no-symlink continuity
is required for every wrapped command. No global Unix, Internet, host-engine/socket
or credential path is added. This is trusted package administration, not ANV macOS
agent/backend isolation or native secret injection.

Native controls now require both IPv4/IPv6 outside positives and inside specific
EPERM/EACCES refusals, sandboxed startup, actual private Unix bind/connect/accept/
exchange and separate outside bind AND connect denials. Each outside direct,
sibling-prefix, parent-path and symlink path has a same-program/same-path outside
positive; connect tests use our own listener and require no incoming connection.
A short /private/tmp base and100-byte control path bound address Darwin pathname
limits. Only original owned socket/alias identities are removed. Existing source,
tool/prefix/archive/keg checks, no-autoremove/cache flags and no-fallback/unknown-
state retention remain.

[Early profile review](182-brew-early-review.md), [original one-file review](182-brew-review.md)
and [narrow final addendum](182-brew-final-review.md) retain the path-length and
bind-versus-connect concerns and source fixes. No remaining concrete scoped blocker
is found. Actual Darwin syntax/enforcement and two-native Homebrew install/test/
removal remain pending. Locally all three embedded control scripts compile and
both unsandboxed Linux Unix programs exchange/clean up; this is not macOS policy
qualification. [Control record](182-ipc-program-control.json).

Existing five receipt controls pass0.146s, twelve completion controls1.296s and four
source controls0.497s; compile/diff/source/link checks pass. No Go/guard/modules
changes or unrelated race/vet replay. Next inspect actual new failure stages and
macOS policy results, then complete the remaining full native/VM/WSL2/PTY/online/
limited real-agent/trusted-app/WinGet/final package/repro/attack-matrix/review scope.
Owner runner/account choices remain deferred. No Linux-subset completion or ETA.
