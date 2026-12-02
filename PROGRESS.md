# Full cross-platform ANV progress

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

Historical evidence001–039 remains unchanged; subset proof does not complete the mandatory contract.
