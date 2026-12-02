# Cross-platform product continuation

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
