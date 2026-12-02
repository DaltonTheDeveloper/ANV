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

New internal host-kernel capability measurement is implemented, with native
process/namespace mapping, pidfd/birth binding, exact volume/mount correlation,
current tmpfs inode metadata and host status/resource/freezer checks. Local tests
pass; actual privileged native Linux controls are pending. Bounded independent
review053 verifies C15/C16 fixes; early review052 remains separate. This has no public process-probe command and enables no Podman Work
or recovery. Source intake still requires the future full adapter and journal.

At source b3b022a, read-only podman-service-check passes actual native Linux
amd64+arm64 request-bound API checks twice. Each request uses the same authenticated
Unix socket checked with SO_PEERCRED, pinned service executable/argv/PID/birth,
socket inode, active attempt, lease and exact provision/configuration. Only bounded
version/info reads are exposed; there is no proxy, TCP, redirect or mutating API.
It accepts no project/auth/image/key data. Bounded independent review049 found no
confirmed defect within this scope; early review047 remains separate. Evidence050
records actual results and negative-test limits;051 verifies current artifacts.
Host-trusted kernel/resource/freezer measurements bound to the container PID/birth
are still required before workspace admission. The API does not implement the
runtimeClient; Work, Trusted and recovery still select Docker.

At current verified application source b3b022a, controlled rootful Linux Podman4.9.3 service
provisioning passes actual amd64 and arm64 readiness, effective isolation and
lifecycle tests. The two owner commands create and supervise a private pinned
profile, reject existing endpoints and changed configuration, exclude concurrent
supervisors, and retain a durable restart block after unknown termination.
They accept no project/auth inputs. The underlying API has full trusted
administrator authority and must never be exposed to an agent. Production
Work/Trusted still select Docker; Podman workspace admission is unfinished.
See docs/design/PODMAN_SERVICE.md and evidence042–051.

Both managed and separate unmanaged synthetic Podman fixtures pass positive
write/network controls, actual UID/caps/NNP/seccomp/private namespaces, resource
bounds, bounded named tmpfs, freezer, subprocess and frozen read-only export,
strict metadata and exact cleanup. Lifecycle tests pass unchanged preexisting
file/link/dead-socket refusal, tamper/hooks/active-lease refusal, normal child
reaping and actual supervisor SIGKILL with retained-marker restart refusal.
Observed cooperative direct-child termination is not a guarantee for all children,
descendants or failures. Rootless, desktop VMs and WSL2 remain unverified.

The initial hosted service attempts correctly refused a world-writable installed
public seccomp policy and parent namespaces. The CI-only explicit administrator
fixture verifies its protected package manifest and hardens only those fixed
root-owned public prerequisites. Product checks were preserved; product code
never invokes sudo or repairs dependencies. Readiness also exposed socket defaults
and package-query HOME writes: fresh private-enclosed sockets now restrict0600,
engine temporary/RPM state uses distinct private roles, and HOME has one pinned
macro. Review found and fixed the exact directory-read predicate. Evidence045
records failed attempts, exact causes and actual passing runs; these are separate
from earlier undiagnosed owner-reported usage-policy notices.

Bounded independent implementation review044 verified fixes for C11 Medium
unknown-child restart authority, C12 Low aliased profile input, C13 Low managed
policy provenance and C14 Medium HOME directory-read semantics. Its isolated
tests/static review and source manifest are separate from actual privileged CI.
Final full-product independent/native/backend/online review remains mandatory.

Optional private Docker workspace state/recovery remains usable: runtime-init,
--runtime-state and backend-recover target exact owned transactions, refuse active
leases/changed identity and retain records. Defaults are nonpersistent; Docker V1
secret-bearing trusted execution retains its existing protocol. Unknown creates,
missing volume identity or corrupt state stay unresolved. Paused recovery may
briefly resume existing isolated processes during removal; it creates no new
session or patch. Read docs/design/RECOVERY.md.

Both current hosted Docker runs pass original guard/trusted-run, expiry/signals,
legacy and migrated edit/test/manual-patch/original-retention, active lease,
actual CLI SIGKILL orphan, paused/idempotent recovery and exact resource cleanup.
The local rootless Docker freezer is still unavailable; there is no bypass.
Evidence037/040/045 is historical journal proof;050 records current regressions.

Two independent current native runs pass all six Windows/macOS/Linux amd64+arm64
core, dotenv/V1–V3, migration/archive lifecycle, signed projection, key defenses,
installers and journal/lease tests with -count=1 and required executed markers.
Packaged runtime-init controls and two empty-cache builds per target pass.
Linux/macOS race/vet/build/source vulnerability scans and assembly also pass.
Service parser/CLI/readiness models run natively on all six; actual privileged
service provisioning is supported and tested only on native Linux.

Ten downloaded ZIP digests match GitHub metadata: six native reports/build pairs,
two independently assembled candidates and two backend observation bundles.
Internal checksums and exact-Git source archives verify; both clean native builds
per target match candidate bytes, all six binaries match across independent runs,
and local Linux bytes match CI. Full reports are in native-core-b3b022a/ and
evidence051. The GitHub connector resolved the prior ZIP redirect blocker.
These are development candidates; full-product packages and final artifacts
remain pending. The full completion job is intentionally red with all80 pending.

Signed project-stage/project-work excludes known originals/current-key exact
copies and private-vault overlap without publishing fingerprints or keys.
Legacy explicit selection lacks that migration policy. Owner source review is
required; encoded/embedded/old/unrelated credentials are not automatically found.
Earlier owner-reported policy notices have no available diagnostic; do not invent
a cause. Old access/reviewer blockers are resolved.

Next: trusted host-kernel/PID/resource/freezer measurement, direct authenticated
mutating Podman workspace client/capability admission and common recovery, then native VM/WSL2 acceptance; portable trusted-application injection;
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
