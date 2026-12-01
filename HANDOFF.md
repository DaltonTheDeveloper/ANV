# Cross-platform product continuation

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

The migration consistency corrections and current-key projection hardening now
have scoped independent Linux correctness verification in evidence026–027.
Canonical source packaging uses exact committed blobs and fixed archive metadata;
all new changes still require the next six-native/real Docker rerun. Full product
security/native/backend/online review and all 80 gates remain incomplete.

Full objective ACTIVE and BLOCKED for release. All 80 required completion cells
still need full evidence; native/core progress does not complete a broad gate.

At application source c09cc9d, actual six-native Windows/macOS/Linux amd64+arm64
jobs pass copy-only V3 migration, byte-exact encrypted original archive retention,
archive-preserving backup/rotation/recovery, signed source projection, key files,
private storage and installer controls. Each native candidate is built twice with
separate clean caches. Actual Linux Docker also passes the migrated signed
edit/test/patch workflow, original retention, legacy-snapshot refusal and existing
isolation/signal/expiry controls. Evidence025 records native jobs, real log markers
and an actual Linux cross-filesystem/kernel-write-failure control.

The new project-stage/project-work path requires an authenticated migration policy
and the owner's signed V2 projection; it refuses known original paths/identities,
exact raw copies and private-root overlap. Legacy stage/work remain explicit
selection without migration policy and are never a fallback. See
docs/design/MIGRATION.md and owner quickstart.

Current artifact ZIP retrieval is blocked by a Cloud proxy CONNECT403 to GitHub's
normal blob redirect; metadata/job logs remain accessible. CI assembly passes,
but local current ZIP verification and cross-host comparison are pending. Earlier
c01348d six-binary downloaded/cross-host proof remains historical in023. The initial broad review turn stopped on an automated cybersecurity flag without
a code finding. Scoped read-only correctness reviews026–027 then completed and
independently verified the recorded fixes; final product review remains pending. Earlier018/022/024 findings
were fixed and independently retested within their exact recorded scope.

Next: run newly added clean Linux cross-filesystem CI/updated source+installer
assembly; finish migration fault/rebind/multiple-original coverage and review;
common Docker/Podman native/VM setup/capability/recovery; portable trusted-app
injection; PTY/full text patches/dependency installation/network and separate
limited auth with real online Codex/Claude/generic agents; WSL2/full matrix,
Homebrew/WinGet/Linux package-manager artifacts and final reproduction/review.

Owner defers native VM/WSL2 runner and dedicated limited account choices until
needed. Local Podman is absent and package installation is unavailable; hosted
Linux runners can support legitimate backend work. Local Docker cannot freeze;
real workspace proof is hosted. Continue achievable work. No merge, tag, release,
external post or publication is authorized.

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
