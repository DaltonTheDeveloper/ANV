# Cross-platform product continuation

The owner expanded the mandatory goal beyond the completed Linux/offline milestone.
RELEASE_GATE.json is now BLOCKED for the full Windows/macOS/Linux amd64+arm64 and
WSL2, Docker/Podman, real online Codex/Claude and generic-agent product contract.
Read harness/COMPLETION_CONTRACT.json and docs/COMPLETION.md. Earlier subset
readiness below is historical; it does not complete or narrow the new goal.
No merge/publication is authorized. Branch and PR #2 remain unchanged.

## Current product progress

Phase12 is starting with controlled synthetic native Linux Podman discovery.
No production backend selection changed. See docs/design/BACKENDS.md and the
early independent design review030; actual discovery results are pending.

Full objective ACTIVE and release BLOCKED. All 80 mandatory cells remain
incomplete until their entire native/backend/online requirements pass.

At application source feabfd6, all six actual Windows/macOS/Linux amd64+arm64
jobs pass native private storage, common dotenv/V1–V3, copy-only exact-original
migration, archive-preserving backup/rotation/recovery, signed source projection,
current-key copy/location refusals and installer/uninstaller controls. Each target
is built twice with separate empty caches. Both Linux architectures also pass
actual different-filesystem migration and kernel write-failure preservation.
Canonical source archives now verify every committed Git blob/mode and match
across all six native targets. Combined development candidates include source,
licenses/provenance/checksums and local installer scripts. Evidence029 pins runs,
logs and artifact metadata; independent scheduled native runs report the same
candidate SHA256 for all six binaries. Local native Linux matches that checksum.

Real Linux Docker migrated edit/test/patch/original-retention and earlier
isolation/signal/expiry checks pass. Linux/macOS race/vet/build/source scans and
contract integrity pass; only full-product-completion deliberately fails.
This is native/core and offline-workspace progress, not complete native trusted
injection, WSL2, VM/backend/online or package-manager acceptance.

Scoped independent Linux reviews026–027 reproduced and verified fixes for mixed
legacy/archive state, corrupt signing seeds, directory publication consistency,
current-key copy/location defenses and an empty-source edge case. A Windows test
assumption was corrected in028 to verify original preservation whether a pinned
rename is denied by the OS or completed and detected by identity checks. All six
native jobs now pass that test. These bounded automated reviews do not replace
final full-product security/native/backend/online review. An initial broader
review turn was automatically flagged without a specific code finding; subsequent
read-only correctness review completed. The cause of earlier owner-reported
policy notices remains unknown.

The project-stage/project-work path requires an authenticated private migration
policy and signed V2 snapshot. Known original/current-key exact copies and private
root overlap refuse; no key/fingerprint is published to the agent. Legacy
stage/work retain their separate explicit-selection contract without that policy.
Selection still requires owner review; encoded/embedded/old/unrelated credentials
are not automatically discovered. See docs/design/MIGRATION.md.

Current artifact ZIP blob redirects still return Cloud proxy CONNECT403. GitHub
job logs/metadata work; CI assembly validates its downloaded native inputs, but
local current combined ZIP verification is pending. Cross-run binary checksums
were compared from actual downloaded CI logs, not unverified artifact metadata.
Older downloaded byte-for-byte proof in023 remains historical.

Next: common Docker/Podman native/VM setup/capability/recovery; portable trusted
application approval/injection; PTY/full reviewed text operations/dependency
installation/explicit network and separately limited auth with real online
Codex/Claude/generic agents. Migration rebind/multiple-original/fault cases, WSL2,
full attack matrix, Homebrew/WinGet/Linux packages and final artifacts/review
remain mandatory. Owner defers runner/account choices until needed. Continue
achievable work; no merge, tag, release, external post or publication is authorized.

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
