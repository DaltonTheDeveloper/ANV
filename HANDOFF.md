# Cross-platform product continuation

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

# ANV continuation handoff

**The offline coding workspace now passes real hosted Linux acceptance.**
Keep branch `feat/anv-v0.1-verification` and draft
[PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2). No merge, tag, release,
package or external announcement is authorized. Main remains the older baseline.

## What changed in this continuation

Pulled the latest branch before editing (`bbc7d06`). Read the completed independent
review and preserved its signal-cleanup and vault-directory-sync fixes. The old
reviewer-assignment blocker is cleared; do not recreate it.

`anv work SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...]` now copies
only reviewed selected files into disposable private memory, streams input/output
to an offline coding program, and captures validated edits as a manual-review
patch. The originals and snapshot remain unchanged. An ordinary failing test can
still save a valid patch; cancellation and unsafe output save none.

The root filesystem stays read-only, UID/GID is 65534, capabilities are dropped,
network is none, and project environment is not inherited. Only a new random,
labelled, bounded Docker-managed tmpfs volume is writable. There is no host
repository/home/.git/secret/socket mount or vault/key input. All processes are
frozen before export. Secret-bearing trusted execution still accepts no mounts
and requires a separately reviewed immutable image and exact signed plan.

## Proof and artifacts

- Application/test/artifact source: `44f6f90d4fcf62ec2cc899444c432011e1394550`.
  Later evidence/documentation commits do not change those sources.
- [Hosted run 46721407961](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46721407961)
  passed Linux/macOS race/vet/build/source scans, original real Linux regressions,
  the new workspace edit/test/patch loop, shell/Go demo and candidate builds.
- The selected test fails before editing and passes after editing; the exported
  patch applies with the system patch tool. Symlink/oversize output and actual
  CLI SIGTERM leave no patch. Container and memory-volume cleanup pass.
- Two clean local four-target builds match. All four downloaded CI binaries
  match local binaries; ZIP/service and internal checksums verify. All four
  binary vulnerability scans and native Linux amd64 candidate core smoke pass.
- [Workspace acceptance](harness/evidence/016-workspace-acceptance.md),
  [artifact provenance](harness/evidence/017-workspace-candidate.json),
  [final report](docs/control/FINAL_REPORT.md), [gate](RELEASE_GATE.json).

The baseline independent automated review remains complete in evidence 013–014.
It covers its recorded source through `281986e`, not this new workspace code.
Workspace checks are implementation-author validation, not a new independent
review or human audit. READY_EXPERIMENTAL means bounded synthetic evaluation,
not production certification or publication authorization.

## What went wrong, and what resolved it

Earlier history included delayed visible commits, a GitHub push-access failure,
malformed tool calls and two owner-reported policy notices. The original
[handoff at f454219](https://github.com/DaltonTheDeveloper/ANV/blob/f4542198e886093b43ce01d9cf1a335d07621648/HANDOFF.md)
preserves that account. No diagnostic explaining those policy notices is available;
do not invent a cause. Access and the independent-review blocker were resolved
before this continuation.

Two concrete workspace problems were diagnosed here:

1. Local rootless Docker lacks cgroup freezing. ANV refuses before source intake.
   Hosted Linux supplies the supported path; no local freeze bypass was added.
2. The first hosted workspace run reached real tests but could not export from
   container-private tmpfs through Docker's archive API. That run failed. A
   Docker-managed local-driver tmpfs volume permits frozen reads while preserving
   the read-only root, memory-only scratch and no-host-bind rules. Actual filesystem
   type/size, metadata, labels and cleanup are checked; the revised run passed.

## Use it and continue

Read [examples/workspace/README.md](examples/workspace/README.md) for the reviewed
tool-image recipe and `scripts/demo-workspace.sh IMAGE_ID` for the synthetic
shell/edit/test example. `docs/USER_GUIDE.md` describes selecting files, running a
tool, reviewing/applying the patch outside the agent, restaging and repeating.

The wider goal remains incomplete. Future product work includes verified named
agent integrations, an explicitly designed online policy, macOS sandboxing,
added/deleted/binary file operations, richer terminal interaction and key
recovery/rotation. None is implemented by this increment. A coding tool and all
dependencies must already exist in the reviewed image; this demonstration uses
real shell/Go programs, not a live language model. Fixed budgets may not fit large
local models. Source selection is owner review, not secret discovery.

Unrestricted host agents can still read retained originals. Owner host, daemon,
authority and reviewed images remain trusted. Expiry/cleanup require a responsive
live supervisor and daemon; SIGKILL, crashes, suspension or disconnect can leave
transaction-labelled containers/volumes behind. Recovery must target the exact
interrupted transaction; see docs/design/OWNER.md and WORKSPACE.md.
