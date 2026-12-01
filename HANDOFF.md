# Cross-platform product continuation

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

In-progress next phase: copy-only V3 migration, encrypted exact original archive,
archive-preserving backup/rotation/recovery and separately signed project-stage /
project-work are implemented. Local race/vet/build and refusal tests pass; new
six-native/real-workspace results are pending. See docs/design/MIGRATION.md.
The delegated review of this new phase stopped with an automated cybersecurity
flag and no specific code finding; it is incomplete, not a passed review. Earlier
completed review scopes below remain unchanged. All full-product gates remain.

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
