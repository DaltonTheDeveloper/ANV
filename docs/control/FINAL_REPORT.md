# Full product completion is BLOCKED

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

Full objective ACTIVE and release BLOCKED. All 80 mandatory cells remain
incomplete until their complete native/backend/online requirements pass.

New controlled rootful Linux Podman service provisioning is implemented; actual
hosted readiness/lifecycle/effective-control checks and final implementation review
are pending. It accepts no project/auth data and does not enable Podman Work.
See docs/design/PODMAN_SERVICE.md and evidence042–043.

At application source d2938d9, optional private runtime state is usable for Linux
Docker work/project-work: runtime-init creates a distinct owner-private directory;
--runtime-state records only fixed engine/image/transaction/native identities;
backend-recover refuses active leases or changed identity, removes only the exact
owned container and memory volume, and retains records. Defaults remain
nonpersistent; Docker V1 secret-bearing trusted execution is unchanged. Unknown
create outcomes, missing volume identity or corrupt records stay unresolved.
A paused orphan may briefly resume existing isolated processes during removal;
recovery never creates a new coding session or patch. See docs/design/RECOVERY.md.

Both hosted Docker runs pass real nine-case recovery/ownership/engine/CID/path
controls, journaled legacy and migrated edit/test/manual-patch/original-retention,
active lease refusal, actual CLI SIGKILL orphan positive control, paused recovery,
idempotence and no-patch/complete resource cleanup. Original guard/trusted-run,
expiry/signals/output/namespace controls pass. The local freezer remains absent;
there is no local bypass. Evidence037/040 distinguishes local stopped-container
controls from actual hosted running/frozen workflow proof.

Two independent native runs pass all six Windows/macOS/Linux amd64+arm64 core,
dotenv/V1–V3, migration/archive lifecycle, signed projection, key defenses,
installers and native journal/lease tests. Tests now use -count=1 and require
specific executed PASS markers, including actual process-death lock release.
Each packaged native binary also passes runtime-init/overwrite/empty-state
controls. Each target builds twice with empty caches; assembly passes.

The connected GitHub artifact download tool resolved the earlier Cloud ZIP
redirect blocker. Eight downloaded ZIP digests match service metadata. Both
combined internal checksum sets and exact-Git source archives verify locally;
both clean native builds per target match their downloaded candidate bytes, all
six binaries match between independent runs, and local Linux bytes match CI.
Six full native reports and proof are in harness/evidence/native-core-d2938d9/ and evidence041.
This is a development candidate; full-product package-manager artifacts are pending.

Bounded independent journal review039 verified fixes for C9 Low optimized-Python
qualification and C10 Low inaccurate no-resume prose. Isolated Linux file/lease/
CLI and protocol-model tests pass; actual daemon/native proof is separately in040.
Earlier scoped reviews026–027/032/035 remain historical at their recorded sources.
Final full-product independent/native/backend/online review remains mandatory.

Controlled rootful Podman4.9.3 discovery still passes actual Linux amd64+arm64,
including effective controls, positive controls, bounded tmpfs, freeze, subprocess,
frozen export, strict backend-specific metadata validation and cleanup. Production
Podman selection/setup/recovery is not enabled. Rootful Linux discovery does not
attest rootless, macOS/Windows VM or WSL2 enforcement.

The signed project-stage/project-work path excludes known originals/current-key
exact copies and private-vault overlap without publishing fingerprints or keys.
Legacy explicit selection lacks that migration policy. Owner source review is
required; encoded/embedded/old/unrelated credentials are not automatically found.
Earlier owner-reported policy notices have no available diagnostic; do not invent
a cause. Old access/reviewer blockers are resolved.

Next: controlled production Podman client/setup/service identity and common
recovery, then native VM/WSL2 acceptance; portable trusted-application injection;
PTY/full reviewed text changes/dependencies/explicit network and separately limited
real Codex/Claude/generic auth. Full migration fault/rebind/multiple-original cases,
Homebrew/WinGet/Linux packages, final artifacts and full independent review remain
mandatory. Owner defers runner/account choices until needed. Keep branch and PR2;
no merge, tag, release, external post or publication is authorized.

## Historical milestone report

# ANV offline workspace candidate report

**READY_EXPERIMENTAL for the documented Linux/offline subset and synthetic
evaluation.** The resumed product increment provides an actual selected-source
edit/test/patch loop. No merge or publication is authorized. Existing verification
branch and draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2) remain.

## Result and preserved boundary

`anv work` validates a retained snapshot digest, copies only its selected text
files into private disposable /work memory, connects program input/output, and
exports a validated patch after freezing the entire container. Originals remain
unchanged; patches require owner review and manual application. Normal program
failure can retain valid edits; cancellation, unsafe output and cleanup failure
produce no patch. A public-tool image recipe and real shell/sed/Go demo are included.

No vault key or selected secret enters this workspace. Root stays read-only;
non-root UID, dropped capabilities, NNP, builtin seccomp, private namespaces,
resource limits, no inherited project environment and network none are retained.
The only writable source area is a fresh, random, labelled 128 MiB Docker-managed
tmpfs volume, never an owner-path bind. Input is extracted as the non-root user;
bounded output archives are validated without host extraction. Trusted-run still
permits zero mounts and only separately reviewed immutable code and signed plans.

See [workspace design](../design/WORKSPACE.md) and
[user guide](../USER_GUIDE.md). This is a generic offline program workflow. No
named online Codex/Claude integration or live model was demonstrated.

## Verification and artifacts

Application/test/artifact source is
`44f6f90d4fcf62ec2cc899444c432011e1394550`. Subsequent report changes do not alter
those paths. All source, prompts, credentials and authorities used in tests are
synthetic.

- [Hosted run 46721407961](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46721407961)
  passed Linux/macOS race tests, vet, build, pinned v1.10.0 source vulnerability
  checks, real Linux isolation and four-target artifact creation.
- Real workspace acceptance requires the original selected Go test to fail and
  yield an empty patch, then streamed input edits the source and the actual Go
  test passes. The exported patch applies with the system patch tool; host source
  and synthetic dotenv remain intact. The probe verifies memory filesystem
  type/size, non-root/NNP/capabilities, read-only root, no inherited project env,
  absent host paths/.env/.git/socket and denied access to a reachable control server.
- Selected symlink and oversized output fail without a patch. A running CLI
  receives SIGTERM and removes its container without a patch. Labelled memory
  volumes are removed. A separate shell/sed/Go demo completes through the public CLI.
- The original guard/trusted-run matrix still passes, including actual namespace
  comparisons, selected-only values, suppressed output, replay/tamper refusals,
  cancellation, signed expiry and baseline/fixed CLI signal controls.
- Local Go 1.27.4 race/vet/build and unit archive/snapshot tests pass. Two clean
  local four-target builds are identical. Downloaded CI artifact 15525034928
  matches its service ZIP SHA256; internal checksums verify, and all four
  binaries match local binaries byte for byte. CI uses PR merge source
  `0972d712aaa8d6616d3e82f28bc548e27421d2f2`; application/test/harness/build paths
  match the recorded branch source.
- Native Linux amd64 candidate smoke passes version/help, synthetic import,
  retained originals, inert references, list/doctor, ciphertext/wrong-key/overwrite,
  owner authority, stage/export and refusal checks. Pinned v1.10.0 scans of all
  four binaries find no known vulnerabilities. Other current candidate targets
  were cross-built, not natively run; hosted macOS tests execute source, not the
  downloaded candidate. Known-database scans do not exclude unknown flaws.

Detailed evidence: [acceptance 016](../../harness/evidence/016-workspace-acceptance.md),
[provenance 017](../../harness/evidence/017-workspace-candidate.json) and
[checksums](../../harness/evidence/017-workspace-artifacts.sha256).

## Review provenance and diagnosed failures

The separate receiving Codex independently reviewed `f454219`, fixed R1 Medium
(ordinary signals bypassed cleanup) and R2 Low (initial vault lacked directory
sync), and verified the resulting baseline through `281986e`. That review is
complete; no critical/high finding was identified within its scope. The same
reviewer implemented its fixes; no human audit or extra independent remediation
review is claimed. [Evidence 013](../../harness/evidence/013-independent-review.md)
and artifact evidence 014 remain unchanged. They do not cover the new workspace
increment, which has implementation-author checks and real CI acceptance.

Local rootless Docker cannot freeze containers (cgroup.freeze missing), so new
workspace execution fails closed before intake. The first hosted attempt
46718674870 reached real tests but failed archive export from container-private
tmpfs. The current managed-memory-volume transport fixes that limitation without
live copying, root relaxation, privileged mode or host source binds. Failed
attempts are preserved in [development evidence 015](../../harness/evidence/015-workspace-development.md).

Earlier access/tool/visibility failures and undiagnosed owner-reported policy
notices are recorded in the [historical handoff](https://github.com/DaltonTheDeveloper/ANV/blob/f4542198e886093b43ce01d9cf1a335d07621648/HANDOFF.md).
There is no evidence establishing the cause of those notices. The push-access
and reviewer-assignment blockers are resolved, not remaining product blockers.

## Unsupported scope and next work

The broader unrestricted-host-agent goal is incomplete: an owner-host agent can
read retained originals. Named online integrations, macOS guard, added/deleted/
binary patches, pseudo-TTY/job control, large-model resource profiles and key
recovery/rotation remain unsupported or unverified. All runtime tools and
dependencies must be preinstalled in a reviewed local immutable image.

Owner host, daemon, authority and image remain trusted. Signed expiry and cleanup
require a responsive live supervisor/daemon; SIGKILL, suspension/crash, host
failure or daemon loss can orphan containers, selected environment and workspace
volumes. Output suppression is not complete side-channel prevention. No guaranteed
memory erasure, automatic source secret discovery, build attestation or exhaustive
power-loss recovery is claimed.

Next product choices are verified agent integrations and terminal/file-operation
support within a separately specified boundary. The completed baseline review
must not be presented as review of future code. No pending reviewer assignment is
being used to block this continuation. Production use and merge/publication are
separate decisions; nothing has been merged or publicly released here.
