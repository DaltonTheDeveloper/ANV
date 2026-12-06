# 181: local Homebrew candidates; actual Debian and Podman component results

Pulled first, read handoff/final report/release gate and updated the mandatory
contract first. Same branch/draft PR #2, no merge/publication/force push. Full
cross-platform release BLOCKED/all80 aggregate gates pending; goal active.

## Implemented macOS development artifacts, not native acceptance

Added an offline macOS AMD64/ARM64 archive/local-formula builder and opt-in native
CI fixture. The builder checks bounded held no-follow regular bytes and supplied
SHA, labels a thin Mach-O64 architecture, emits exact deterministic USTAR/gzip
binary/license/notices/development metadata, and writes new outputs exclusively.
Its static Ruby accepts no caller code; local URI is percent-encoded inside a
non-interpolating literal, with exact archive SHA/macOS/architecture requirements.
Source/header labels are not native attestation. Formula URI is host-bound;
archive bytes, not different local-path formula bytes, repeat identically.

The fixture requires actual source-matched native-core output, native cached
Homebrew/Ruby and sandbox-exec. Tool/prefix/repository, own tap/keg and exact
archive/formula identities are checked. Existing ANV formula/rack/bin/opt targets
including dangling aliases refuse. A unique local tap is created without remote
fetch. All Homebrew calls inherit deny-network, with an outside loopback positive,
inside startup positive and a specific EPERM/EACCES network refusal. HOME/cache/
temp/logs are separate and fixed update/analytics/API/cleanup/upgrade/autoremove/
dependent checks are disabled. Recognized cache/no-mutation configuration is
required before install. Missing cached prerequisites refuse; no bootstrap,
network/force/cleanup fallback is introduced.

Native CI must prove install, exact binary/version and brew test, owned uninstall/
untap, prior formula versions and synthetic original/vault/unrelated metadata
retention. Failed state is retained; report readability alone cannot establish
success without actual producer exit0. This is trusted package-test administration,
not a sandbox for arbitrary Ruby/packages or ANV macOS agent/backend admission.

[Early review](181-early-review.md) and [bounded six-file implementation review](181-security-review.md)
preserve F1 Medium (missing autoremove suppression) and F2 Low (untap may already
remove its empty parent). Fixed by explicit recognized NO_AUTOREMOVE and checked
owned absence/original empty-directory removal. Final frozen hashes find no
unresolved concrete blocker. Only four unprivileged archive/recipe controls ran
in the reviewer snapshot; no Ruby/brew/macOS/sandbox/install/provider execution.
Actual two-native Homebrew acceptance remains pending. [Usage](../../packaging/README.md).

## Actual native Debian component passes

Source31a74a6 native run47247919011 has all six native jobs and assembly SUCCESS
by [API status](181-native-status.json). Other full native/source/assembly payloads
were not reread. Both original Debian ZIPs pass API digest/size, closed bounded
inventory/EOF, repeated package equality, exact archive contents/binary hashes,
source-bound driver/builder hashes and original four command exit0 checks.
Actual checkout91997dcebe91d9c426b9580051ee583edcbc642c has complete tree
27d96228ed9677eb12c9c4f0ff80404d6fd09775 equal to the head tree.

Install/query/exact native version/purge and retained synthetic metadata pass on
AMD64/ARM64. This qualifies the isolated-root package component, not all native
features or a release. [Proof](181-debian-verification.json) ·
[original artifact pins/inventory](181-debian-artifact-pins.json). Original report/
command/checkpoint bytes are retained. Full Debian binary ZIPs remain in Actions/
local scratch rather than copied into the repo. No install ran on this workspace.

## Podman remote: ARM64 pass; AMD64 unknown full-case timeout

At sourcec836ec7 actual ARM64 remote job144754031929 passes. Original ZIP/source/
full-tree, strict reader/stream/manual-patch/hash-linked native journal/nonces/
process-I/O checks pass all five cases/five guarded transactions. The retained
native-prelude fingerprint matches its producer claim; the entire underlying
prelude was not independently replayed. Actual AMD64 job144754031643 completes
wrong-binding, source-free check and bad-local-plan, then full Work exceeds its
300-second fixture bound. Original report remains qualification-false and state
retained. No cause is invented, timeout increased, cleanup/adoption authorized or
passing ARM result substituted for AMD64.

[Original receipts and exact limits](181-podman-verification.json) ·
[API statuses](181-podman-status.json) · [original ZIP pins](181-podman-artifact-pins.json).
These are original CI receipts, not independent native execution or full backend/
VM/WSL2/PTY/online/recovery qualification. Inspect the next source-matched AMD64
result and collect bounded failure-stage evidence if the timeout recurs.

## Validation and remaining scope

Local four inert-header archive/recipe tests pass0.021s, including input mismatch,
FIFO/symlink/existing output, link/set-ID/extra/duplicate/changed archive rejection
and Ruby URI injection controls. Twelve completion tests pass1.235s and four source
tests pass0.477s; compile/diff/source/link checks pass. Go/guard/modules unchanged;
no unrelated race/vet or historical proof replay repeated. Native behavior awaits
actual new macOS CI; this Linux workspace has no Homebrew/Ruby/macOS sandbox.

Continue actual Podman/native Homebrew failures first, then common native/desktop
VM/no-share/WSL2 setup/admission/recovery, PTY/cancellation, enforced online policy
and separate limited real Codex/Claude/generic auth, portable trusted native
application injection/faults, full attack matrix, WinGet/other Linux/final six
packages/reproducibility and final independent review. Runner/account choices
remain owner-deferred. No Linux-subset completion, publication or full-product ETA.
