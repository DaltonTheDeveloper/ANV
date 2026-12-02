# Full product completion is BLOCKED

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

The strict Podman4.9.3 metadata parser now passes live response qualification on
both actual Linux architectures. Bounded independent review035 verified both
harness fixes; current native/Docker/discovery proof is in036. Production still
selects Linux Docker; controlled Podman setup and recovery remain unfinished.

New opt-in Docker workspace journal/recovery is implemented and passes local
synthetic real-Docker ownership/engine/identity/refusal controls. Final scoped
review and hosted/native process-death/CLI/frozen recovery checks are pending.
See docs/design/RECOVERY.md and evidence037–038. Existing default workflows and
Docker V1 trusted execution retain their prior scope; Podman is not enabled.

Full objective ACTIVE and release BLOCKED. All 80 mandatory cells remain
incomplete until their entire native/backend/online requirements pass.

At application source d0a3d97, both independent hosted native runs pass all six
Windows/macOS/Linux amd64+arm64 core/lifecycle/migration/projection/installer
jobs and source-matched development-candidate assembly. Each target is built
twice with clean caches; all six binary SHA256 values match across the two runs.
Both Linux architectures retain actual different-filesystem and kernel
write-failure controls. Exact-Git canonical source archives verify across all
targets. Evidence036 records current runs, artifact metadata and downloaded-log
digests; evidence029/033 remains historical proof.

The closed runtimeClient retains the pinned Docker client through background
cleanup, validates exact transaction/known immutable IDs before removal, and
requires present correctly typed resource and false-valued security fields.
Actual Docker missing-field/ownership controls, synthetic backend-check, migrated
and legacy edit/test/patch loops, signals, expiry and cleanup pass in hosted Linux.
The cold Go sample initially exceeded the existing 256 MiB limit; lower compiler
GC settings fixed that fixture without changing sandbox limits. Evidence032–033
records the failure, bounded independent review and actual passing rerun.

Controlled rootful Podman4.9.3 discovery passes on actual Linux amd64+arm64:
effective resource/namespace/capability/NNP/seccomp checks, positive network and
write controls, bounded named tmpfs, freeze, edit/subprocess, frozen reads and
cleanup. Explicit Podman nocopy syntax and synthesized HOME/HOSTNAME were fixed.
This is discovery only: production still selects Linux Docker, with no Podman
selector, controlled setup/recovery journal or desktop VM support yet. See
docs/design/BACKENDS.md and evidence030–031. Rootful is not rootless proof.

Scoped migration reviews026–027, runtime-client review032 and metadata review035
are complete within their recorded Linux/source scope. Final full-product review remains mandatory.
The original owner-reported policy notices have no available diagnostic; do not
invent a cause. Prior access/reviewer blockers are resolved. An initially flagged
broader automated review was followed by completed ordinary read-only reviews.

The project-stage/project-work path requires private authenticated migration
policy and a signed V2 snapshot. Known original/current-key exact copies and
private-root overlap refuse; fingerprints/keys are never published to the agent.
Legacy stage/work retain explicit selection without migration policy. Owner
review is required; encoded/embedded/old/unrelated credentials are not DLP-covered.

Cloud artifact ZIP redirects still return proxy CONNECT403. CI assembly validates
downloaded native inputs, and actual independent CI log checksums match, but local
current combined ZIP byte verification is pending. Historical downloaded proof023
is not current artifact proof.

Next: production Podman client with controlled setup/recovery, then native VM/WSL2
verification; portable trusted-application injection; PTY/full reviewed text
changes/dependency installation/explicit network and separately limited real
Codex/Claude/generic auth. Migration rebind/multiple-original/fault cases,
Homebrew/WinGet/Linux packages and final artifacts/review remain mandatory.
Owner defers runner/account choices until needed. Continue achievable work;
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
