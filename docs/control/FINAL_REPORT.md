# Full product completion is BLOCKED

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

Full objective ACTIVE and BLOCKED for release; do not stop or redefine it as a
Linux subset. All 80 required completion cells still need their full evidence.
Native/core partial progress is recorded separately from gate completion.

Through application source c01348d, actual six-native runs on Windows/macOS/Linux
amd64+arm64 pass private storage, common dotenv/V1+V2, key files, encrypted backup,
fresh-authority rotation/recovery and install/uninstall/tamper controls. Two clean
cache builds per target match. Downloaded candidates from independent native
hosts match byte for byte on all six targets; service ZIP/internal checksums
verify. Evidence023 records immutable runs/artifacts/hashes. This is not WSL2,
backend/VM/online, package-manager or full-native completion.

Early review018, lifecycle review022 and installer review024 preserve exact scope.
Metadata-gate bypasses, Unix new-directory parent sync and installer publication
integrity were fixed and independently retested. Native six install tests pass;
no future-code/final-product certification is claimed. New key files are explicit
owner-private outputs, not argv values, and never enter work/agent commands.
See docs/OWNER_QUICKSTART.md and packaging/README.md.

Next: implement secure migration plus mandatory original/private-root projection
exclusions using the reviewed design in docs/design/MIGRATION_NATIVE_PROPOSAL.md;
implement the common backend interface and actual Podman native/VM support without
weakening Docker; portable trusted-app approval/injection with real enforcement;
PTY, full reviewed patches, dependency install, explicit network and separate
limited agent auth with real Codex/Claude/generic tests. WSL2, complete attack
matrices, Homebrew/WinGet/Linux packages, final artifacts/review remain required.

Owner defers runner/account decisions until needed. Local Podman is absent and
this Cloud lacks a package helper/sudo; standard Ubuntu hosted runners advertise
Podman4.9.3 and can be used for legitimate Linux work. Current local Docker lacks
freezing; actual Linux workspace proof is hosted. Self-hosted runner inventory
API returned403, which does not establish absence. Continue achievable work.
No merge, tag, release, external post or publication is authorized.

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
