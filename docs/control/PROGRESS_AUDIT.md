# ANV review brief

Updated 2026-12-04, increment 185. Same `feat/anv-v0.1-verification` and
[draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
**Full product BLOCKED; goal active; all 80 aggregate completion gates pending.**
These aggregate gates each require more than the passing component tests.

## Review priorities and ways to speed up

The full product is unfinished. Passing component checks do not satisfy any
aggregate gate by themselves. Audit the current evidence, source commits and
scope limits before comparing test counts or increment numbers.

1. Read [PROGRESS.md](../../PROGRESS.md), this brief, [HANDOFF.md](../../HANDOFF.md),
   [the contract](../../harness/COMPLETION_CONTRACT.json) and [release gate](../../RELEASE_GATE.json).
2. Verify the current evidence below; separate original receipt inspection from
   independent execution. Earlier Podman timeouts remain unexplained.
3. Check the Homebrew fixture's nested-sandbox failure. Preserve the mandatory
   outer policy. The new fixture implements the supported custom-prefix/non-admin
   path, with actual native acceptance still pending. Do not fake its inherited-sandbox descriptor,
   patch Homebrew, or assume an unsupported NO_SANDBOX variable works.
4. Concentrate implementation on the common cross-platform sandboxed coding
   workflow and its real acceptance. Avoid repeatedly replaying unchanged
   green receipts, writing more status history, or increasing timeouts without
   a demonstrated cause. Use existing CI runs rather than duplicate dispatches.
5. Review VM/no-share/WSL2 admission, PTY cancellation/recovery, enforced network
   policy and separate limited real-agent auth as product requirements. Keep
   project secrets outside agent code/mounts. Runner/account choices remain
   owner-deferred; there is still independent implementation work to do.

Historical usage-policy notices have no available diagnostic reason. No automatic
approval rejection was observed in this increment, and no cause is invented.
There is no defensible date for full completion while the remaining implementation
and native/online acceptance are unmeasured.

## Read this before judging progress

### Latest 185: explicit remote setup and a narrow native Git correction

Added administrator-only public worker descriptions and owner-private canonical
remote profiles with independently pinned administrator digest/host key and a
separate transport-key domain. Setup creates no worker transaction, connects to
no server and grants no backend/VM/PTY/online admission. Review integration gaps
in native evidence flags and Windows fixture DACL protection are fixed.
Full local race/vet, focused controls and an actual local Linux CLI setup pass;
fresh six-native owner and Linux-root descriptor acceptance remain pending.

Original84 native Windows/Linux both architectures pass by API; both macOS
fixtures fail during local Git clone before cache/user/package tests. Original
small ZIPs/source blobs/full tree verify that failure. A fixture-only two-path
Git configuration fixes the synthetic reproduction, preserving the outer policy;
actual macOS repair remains pending. [Evidence and reviews](../../harness/evidence/185-remote-setup-native-git.md).

Full product BLOCKED/all80 aggregate gates pending; goal active. Existing guard/
SSH protocol and mandatory scope unchanged. Same branch/draft PR #2; no merge/
publication. Continue actual native setup/package results, then the common VM/
WSL2, PTY/recovery, enforced online/separate limited real-agent, trusted-app,
final package/repro/full attack-matrix/review requirements.

### Latest 184: preserve the outer policy in a fresh Homebrew fixture

Implemented a disposable native macOS fixture with a fresh disabled-login,
non-admin account and offline custom Homebrew prefix. Every brew command retains
the unchanged outer policy and all native network/IPC controls. The supported
nested-sandbox option requires actual non-admin/prefix/Ruby checks; no fallback.
Review found and fixed a masked sudo oracle and staged-source/Git association.
Nine local package/cache controls,12 completion and4 source controls pass;
actual two-architecture macOS setup/install/test/remove remains pending.
[Implementation, review findings and exact prerequisites](../../harness/evidence/184-custom-prefix-homebrew.md).

Full product BLOCKED/all80 aggregate gates pending; goal active. Go/runtime/guard
unchanged. Same branch/draft PR #2; no merge/publication. Next inspect actual
native results and continue common native/VM/WSL2, PTY/recovery, enforced online/
limited real agents, trusted-app injection and final package/matrix/review work.

### Latest 183: verify both Podman remote architectures; record macOS package blocker

Both source688 Podman finite remote jobs pass. Original AMD64/ARM64 ZIPs
verify API digest/size, exact checkout/full tree, five cases/five transactions,
streams, manual patches, native journals and actual process/I/O outcomes. This
is finite native Linux loopback component proof. Earlier AMD64 timeout causes
remain unknown; desktop VM/WSL2/PTY/online/recovery qualification remains open.
[Original evidence and reproduction](../../harness/evidence/183-podman-results-macos-blocker.md).

At source90, Windows/Linux jobs pass on both architectures by API status; both
macOS jobs fail and assembly is skipped. The original ARM64 Homebrew receipt
passes IPv4/IPv6 denial and private/outside Unix IPC controls, then installation
fails applying Homebrew's inner sandbox. No successful install/test/remove or
complete native candidate is claimed. The mandatory outer policy remains.

Full product BLOCKED; all80 aggregate gates pending; goal active. Next resolve
the package fixture using supported Homebrew behavior, then prioritize the common
native/VM/WSL2 coding path, PTY/recovery and enforced online policy with separate
limited real-agent auth. Trusted-app injection, packages/repro/full attack matrix
and final review remain. Same branch/draft PR #2; no merge/publication.

### Latest 182: collect failure stages; correct Homebrew private IPC

Podman AMD64 repeats the300s full-case timeout at31a after its early controls.
The cause is still unknown; no timeout/guard/cleanup criterion is waived. Added
bounded read-only original-ID journal metadata and peer counter hints on failures
only, before/after owned shutdown. Hints always remain unqualified and grant no
liveness/absence/recovery authority. Review-found FD leakage and uncharged refused
reads are fixed and reproduced in six passing local filesystem controls.
[Original failures, reviews and exact scope](../../harness/evidence/182-failure-diagnostics-private-ipc.md).

Both first688 Homebrew jobs reach installation but the old fixture profile blocks
Homebrew's own Unix bind. The revised mandatory Internet-denial policy permits
only private temporary-tree IPC, with IPv4/IPv6 and separate outside bind/connect/
prefix/alias/parent-path controls. Short Darwin socket paths and original identity
checks remain. Actual macOS policy/install results are pending; no macOS agent/
backend or native secret-injection admission follows. Go/guard/modules unchanged.

Full release BLOCKED/all80 aggregate gates pending; goal active, same branch/draft
PR #2, no merge/publication. Inspect fresh diagnostics/native Homebrew results,
then continue all remaining common native/VM/WSL2, PTY/recovery, enforced online/
separate limited real-agent, trusted-app, final packages/repro/attack-matrix/review
requirements. Runner/account choices remain owner-deferred.

### Latest 181: Homebrew development tooling and actual package results

Implemented macOS AMD64/ARM64 local archive/formula generation and a native
install/test/remove fixture. Four local archive/URI/refusal controls pass;
actual Homebrew/macOS behavior remains pending. Review found missing autoremove
suppression and an untap-parent assumption; both are fixed. Every brew command
requires the fixture's deny-network profile and recognized fixed configuration.
This does not provide ANV macOS agent/backend or native secret-injection admission.
[Implementation, original review findings and exact limits](../../harness/evidence/181-homebrew-debian-podman.md).

Source31a74a6 has six native jobs and assembly PASS by API status. Both original
Debian component receipts verify source/full-tree, repeat package bytes and actual
isolated install/query/version/purge with retained synthetic metadata. Other full
native/source/assembly payloads were not reread. Sourcec836 Podman ARM64 remote
passes original strict five-case receipt checks; AMD64 passes early controls then
exceeds the full-case300s bound. Cause unknown; original failure/state retained,
no timeout waiver or whole-backend qualification. Docker2arch proof remains180.

Full release BLOCKED/all80 aggregate gates pending; goal active, same branch/draft
PR #2, no merge/publication. Next inspect fresh AMD64 Podman/native Homebrew
results, improve bounded failure diagnostics if needed, and finish common native/
VM/WSL2 setup/recovery, PTY/cancellation, enforced online/separate limited real
agents, portable trusted-app injection, WinGet/final packages/repro/attack matrix/
final review. Runner/account choices remain owner-deferred.

### Latest 180: verify both Docker remote architectures; fix dpkg PATH

Sourcec836ec7 now passes both actual native Linux Docker remote jobs. Both original
ZIPs verify exact PR merge checkout/full tree, API digest/size, five cases/five
guarded transactions, original streams/journals/manual patches, actual process/I/O
completion and native preludes. Both binary hashes equal the corresponding native
Debian payloads. This is bounded finite loopback component proof; Podman, VM/no-share,
WSL2, PTY, online and full recovery remain unqualified.
[Original results and exact scope](../../harness/evidence/180-dpkg-path-remote-result.md).

Both native Debian jobs refuse their first install because the fixed scrubbed
PATH omitted administrative directories. Added only those fixed directories;
no install/preflight/source check is waived. An unprivileged no-act control
reproduces old exit2 and fixed exit0 without installing files. Actual native
install/query/version/purge and later root protocol steps require fresh CI.

Full release remains BLOCKED/all80 aggregate gates pending; goal active. Same
branch/draft PR #2; no merge/publication. Continue source-matched native/package
and Podman acceptance, then the full common native/VM/WSL2, PTY/recovery, enforced
online/separate limited real-agent and final native application/package/repro/
review requirements. Owner runner/account choices remain deferred.

### Latest 179: repair actual remote failures; prepare Debian candidates

Original Docker AMD64/ARM64 remote tests pass wrong-binding, then refuse the
source-free check. Code inspection finds the guard's normal journal status line
was counted as guest stderr; the adapter now separates only that exact canonical
first line and retains every guest byte. Original Podman remote jobs refuse a
dirty checkout before setup; only that shard's output now moves to runner temp.
Guard policies and required tests remain. Fresh actual acceptance is pending.
[Original failures, fixes, tests and reviews](../../harness/evidence/179-remote-fixes-debian.md).

While CI ran, added offline deterministic Debian development-package construction
and native isolated-root install/query/version/purge CI for both Linux arches.
Local archive/refusal and AMD64 extraction/version controls pass; root installation
and ARM64 execution were NOT run here. Full race/vet and focused remote/contract/
source controls pass. These components do not complete a platform or release gate.

Full cross-platform release remains BLOCKED/all80 aggregate gates pending; goal
active, same branch/draft PR #2, no merge/publication. Next inspect fresh actual
remote/native package results, fix demonstrated failures, and continue VM/WSL2,
PTY/recovery, enforced online policy/separate limited real agents and final native
trusted-app/packages/reproducibility/review. Runner/account choices remain deferred.

### Latest status

The remote transport and real-backend acceptance drivers are committed. New
commits288bd4b/9f77431/fafea85 have no observed automatic PR workflow runs; the
cause remains unknown. Manual dispatch now has source-fafea85 native, verify
and Podman jobs actually in progress. The new Docker workflow path returns404.
Its unchanged dedicated two-architecture jobs now live in the existing registered
reviewed-workspace workflow, so they can be dispatched without merging. Existing
jobs, cases, permissions and deadlines remain. [CI diagnosis/results](../../harness/evidence/178-ci-routing.md).

77 local Python controls plus race/vet pass at177; actual new guarded remote
results are still pending. Do not read queued/running jobs or prior component
passes as product completion. Full cross-platform release remains BLOCKED, all80
aggregate gates pending; same branch/draft PR #2, no merge/publication. Next:
inspect these exact-source remote results, fix demonstrated failures, then deliver
VM/WSL2 setup/recovery and limited real online agents. Runner/account choices stay
deferred. No defensible full-product ETA is available.

### Where to speed up

The current bottleneck is getting the implemented end-to-end path through actual
backend jobs, then fixing their first demonstrated failure. Repeated broad local
proof replays, more transport scaffolding, and historical artifact reinspection
do not close missing VM/online features. Prefer focused defect reproductions and
source-matched acceptance results. Passing component counts and increment numbers
are not a completion percentage. Retain the full80-gate contract and boundary.

Current177 implements actual remote guard acceptance drivers, with dedicated
Linux Docker jobs and a Podman remote-signed shard instead of extending old
batches. Expected125 is deliberately unqualified: owner exit1 alone cannot prove
that terminal outcome. The current slice requires source-free control, normal
edit/create/delete/test/exit7/manual patches and stage-bracketed refusals.
Root execution is pending; local77 tests/child controls do not qualify it.
[Findings/fixes/limits](../../harness/evidence/177-remote-guard-acceptance.md).

Source176ddbe459 has six native+assembly PASS statuses. No payload replay here or
new177/native backend/VM/online qualification follows.

Earlier176 corrects a demonstrated CI output-placement defect: source175's
Linux CLI/core and required root controls pass, but the root log is untracked in
the checkout and packaging correctly refuses it. The fix moves only that log to
runner temp; source validation stays strict. [Receipts/fix](../../harness/evidence/176-ci-clean-checkout.md).
Full native packaging and actual guarded remote acceptance remain pending.

Earlier175 implements experimental finite remote transport/dispatch around the
existing signed projection/guard/manual-patch path. Early implementation review
found a real promoted ReaderFrom capture bypass and named-path/self-image identity
gap, plus cancellation/publication/retention deficiencies; original reports,
reproductions, fixes and bounded final review are retained. Local checks pass;
new native/root and actual guarded remote end-to-end acceptance remain pending.
This is not VM/WSL2/PTY/online/recovery qualification. [Evidence](../../harness/evidence/175-authenticated-remote-worker.md) ·
[usable command/configuration guide](../REMOTE_WORKER.md).

Source95e5f56 separately passes six native jobs and assembly. Six original
supplements verify the keyless app-bundle CLI flag and exact source/full tree;
no current175/whole-platform/new-remote qualification follows.
[Source-bound proof](../../harness/evidence/175-174-native-bundle-results.json).

The earlier keyless-bundle increment (171) adds keyless native application binary bundle
preparation: `app-stage` / `app-check`, private read-only copies, machine/dependency
checks, original retention and digest checks. Native application approval,
execution, process containment and credential delivery remain unsupported.
Source95e5f56 has scoped six-native CLI proof; the new175 candidate needs refresh.
[Usage](../NATIVE_APPLICATIONS.md) · [implementation/reviews](../../harness/evidence/171-keyless-native-bundle.md).

Phase 169 repaired documentation only. The previous top-level `PROGRESS.md` opened
with a phase-132 failure, while the newer handoff described phase 168. The old
audit also repeated many historical updates above its review advice. This made
current progress hard to assess. The new entry points are compact; all old text
is retained in [audit history](PROGRESS_AUDIT_HISTORY_168.md) and
[progress history](../../PROGRESS_HISTORY_168.md).

Read [HANDOFF](../../HANDOFF.md), [FINAL_REPORT](FINAL_REPORT.md),
[RELEASE_GATE](../../RELEASE_GATE.json), and the
[completion contract](../../harness/COMPLETION_CONTRACT.json) before editing.
Pull first, retain this branch/PR, and update the mandatory contract before
product changes. No merge, publishing, external post or force push is authorized.

## Implemented features and exact limits

| Feature | Evidence or usable entry point | Limit |
| --- | --- | --- |
| Dotenv/vault, original-preserving migration, rotation/backup/recovery, signed source projection | [Owner guide](../OWNER_QUICKSTART.md), [migration design](../design/MIGRATION.md), `internal/vault/` | Scoped six-native core/lifecycle evidence; portable trusted-app injection, exhaustive faults, WSL2 and final full-product native gates incomplete |
| Offline reviewed coding loop on native rootful Linux Docker | [User guide](../USER_GUIDE.md), [reviewed workspace](../design/NATIVE_REVIEWED_WORKSPACE.md), `internal/guard/` | No equivalent desktop VM/WSL2 or online-agent qualification |
| Explicit experimental native rootful Linux Podman finite and terminal workflows | [Finite guide](../FINITE_PODMAN_WORKFLOW.md), [terminal guide](../PODMAN_TERMINAL_WORKFLOW.md), [recovery limits](../PODMAN_RECOVERY.md) | Full active/unknown cancellation/recovery and common native/VM admission unfinished |
| Offline dependency installation and saved work plans | [Dependency example](../../examples/dependencies/README.md), [work plans](../WORK_PLANS.md) | Offline local package only; no online registry/auth claim |
| Keyless native application bundle preparation | [Usage](../NATIVE_APPLICATIONS.md), `internal/nativeapp/`, source-bound local tests/review | Source95e5f56 scoped six-native proof; current175 refresh pending; no approval, execution or credentials |
| Latest selected-backend capability command | [Usage](../BACKEND_CHECKS.md), [phase-168 evidence](../../harness/evidence/168-source-free-podman-capability.md) | Two actual sourcefd98cc8 receipts verified; current171/native/full-backend admission separate; no recovery/new-platform grant |

The agent must never receive project values, original dotenv files, owner stores,
host source/home/vault/key mounts or engine sockets. Inert refs, encrypted
owner-private secrets and separate trusted execution remain mandatory. No proxy,
telemetry, ANV accounts or cloud dependency is introduced. Unsupported execution
must continue to refuse.

## Tests and failures — keep their scope separate

* Phase171 full local race passes: cmd3.115s/nativeapp4.281s, unchanged guard
  cached. Vet exits0 and72 Python controls pass. Cross-built image parser fixtures
  are not native Windows/macOS execution.
* Early bundle review reproduced a real gap: Go1.27.4's PE imported-library
  function is a stub, so the proposed DLL allowlist was ineffective. Explicit
  bounded import parsing plus valid allowed/unreviewed DLL controls fixes it.
  Executable and manifest attribute checks also now both refuse changes.
* Final23-source bounded implementation review and a separate two-document
  addendum find no remaining defect. Original acceptance reproductions, corrected
  refusal replays and two mutations are retained. The early broader native-app
  design review is not certification of a native secret launcher.
* Prior sourcefd98cc8 CI is FINAL:70success/1failure across71jobs. All component
  job statuses pass; only the mandatory incomplete-product gate fails.
  [Snapshot](../../harness/evidence/171-170-jobs.json).
* Both original Linux AMD64/ARM64 legacy Work ZIPs pass API digest/size, closed
  bounded inventory/EOF, exact source/full-tree and35-record capability checks.
  Four normal project cases per architecture are reported. These are original
  receipts, not independent native execution. Other candidate/full-source/
  assembly payloads were not reread. [Proof](../../harness/evidence/171-170-capability-results.json).
* The earlier source168 AMD64 capability failure remains retained. A separate
  two-minute ceiling enclosed the full Work pipeline;170 shared the existing
  thirty-minute Work budget. Passing refreshed receipts do not prove the exact
  stage/cause of that historical generic refusal.

Earlier owner-reported usage-policy notices have no available diagnostic in the
recorded evidence. Their cause remains unknown. Current release incompleteness
comes from unfinished product requirements; no policy cause is invented.

## Remaining work in priority order

1. Inspect fresh177 actual remote Docker/Podman source-bound receipts and failed
   prerequisites. Keep transport mocks, author receipts, actual root execution
   and VM/online/full-platform qualification separate.
   Preserve original source-bound reports; fix demonstrated defects, retain
   unknown outcomes and reproduce the intended positive/negative case.
2. Deliver a complete common Docker/Podman owner workflow through native and
   desktop VM/WSL2 admission, setup and exact recovery. Start with an early
   boundary review and a concrete end-to-end slice; reuse existing native guard
   checks. No fallback may give agent code host/engine/owner-store access.
3. Complete active/unknown cancellation and recovery, explicit online network
   enforcement and separate limited agent authentication; run real Codex,
   Claude and generic agents with synthetic project secrets and positive/negative
   leak controls. A local package install or mock agent cannot satisfy this.
4. Complete separate native-app approval/execution with code-loading closure and
   atomic Windows job containment; finish native migration/filesystem
   faults, full required platform/backend/agent attack matrix, six final native
   binaries/installers/packages, reproducibility and final independent review.

The owner deferred runner/account selection: “we will decide that when we’re
there.” Do not request credentials now or treat that decision as permission to
reduce scope. Actual desktop VM/WSL2/native architecture runners and dedicated
limited provider accounts remain external acceptance prerequisites; corresponding
implementation and runnable verification must precede a request to use them.
Current commands and prerequisites are in [COMPLETION](../COMPLETION.md),
[COMPATIBILITY](../COMPATIBILITY.md), and the linked workflow guides. Unimplemented
platform/online drivers cannot yet provide final runnable acceptance; that is
remaining engineering work, not an owner setup task.

## What to speed up and what to review

Repeated tiny component/evidence phases have delayed broader usable integration.
Documentation drift also made progress appear stalled. Security checks remain
necessary; the execution process and duplicate proof work deserve scrutiny.

* Implement a usable end-to-end slice per phase, with early review and an actual
  positive/negative acceptance target. Avoid another standalone model/helper
  being presented as product completion.
* Reuse source-scoped verification and the candidate build recipe. Do not
  repeatedly download/reprove unchanged historical binaries or copy new bespoke
  evidence readers for routine changes.
* Keep durable updates short and link original reports. Documentation-only
  updates can skip duplicate CI after verifying operative source is unchanged;
  code/security/build/harness changes still require their applicable checks.
* Diagnose failures from exact source and retained originals. Separate fixture
  administration, job statuses, receipt inspection and actual native execution.
* Review whether the VM/transport and online policy designs can reach the full
  required matrix with less new authority and fewer moving parts. Reject any
  shortcut that exposes project secrets or host sockets to agent-controlled code.

There is no defensible full-product ETA yet. Remaining integration is substantial;
finishing one Linux feature does not complete v0.1. This brief is a review aid,
not a certification or a change to the completion contract.
