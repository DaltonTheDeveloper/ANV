# Progress and review brief

## Current 168: check the selected Podman workspace before project intake

Added the experimental Podman route for `backend-check-changes IMAGE`: explicit
protected profile plus initialized private runtime state, with the existing
native owner-platform gate. The check submits only fixed generated public text,
one absent candidate and `/bin/sleep 0` through the existing finite Work path.
It validates exact returned text, empty output, exit0 and current context. The CLI
prints one fixed status; typed refusals and retention limits remain. Docker
behavior is unchanged. [Usage](../../docs/BACKEND_CHECKS.md).

Native acceptance is wired into the two existing legacy AMD64/ARM64 Work jobs,
before project/key/vault creation: fresh private state, uninitialized-state
negative, actual CLI initialization and success, complete service-bound journal,
exact resource sets and checked observer closure. Failed state is retained.
Actual new capability acceptance remains PENDING; no added backend/VM/WSL2,
PTY/cancellation recovery, auth, cleanup or retry grant follows.

Local full race/vet and 72 Python tests pass. Independent review found and fixed
status-write cancellation, missing native/execution receipt associations and a
nested float/int binding comparison. The new verifier and controls are registered
in ordinary CI and source freshness; an AST dependency check also closes the
older publication-matrix fingerprint omission. Both final reviews find no unresolved defect. Their original
finding/control evidence is recorded with [phase evidence](../../harness/evidence/168-source-free-podman-capability.md).

Parent source49f2953 CI is FINAL: 69 success / 2 failure across all71 jobs. Six
native/core and assembly, both Docker reviewed/PTY jobs, and all Podman Work/PTY
jobs pass. Two original Linux native report/checksum ZIPs verify the new bounded
pidfd groups and actual owned-child controls. No candidate/full-source/assembly
archives were reread or independently executed. The remaining component failure
is ARM publication-phase service readiness, before its intended fault matrix;
its cause is unknown. Original failure and exact source are retained. The other
failure is the mandatory incomplete full-product gate. Passing jobs do not prove
historical causes or a whole-cohort/full-backend repair.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Next: actual new capability results; common Docker/Podman native/VM/WSL2 admission
and recovery, full cancellation, explicit online policies and limited real agents,
portable trusted-app/migration faults, complete attack matrix, six final packages/
reproduction and final review. Runner/account choices remain deferred. Same
branch/draft PR #2; no merge/publication. No defensible full-product ETA.

## Historical 167: bounded pidfd interruption handling

Fixed a reproduced availability defect in the shared Linux pidfd liveness probe.
A signal-interrupted zero-timeout poll may be re-observed on the same owned fd,
up to eight calls. Only literal EINTR with no event data can continue. Events,
other errors, inconsistent results, invalid descriptors and exhaustion refuse.
Every sample uses a fresh frame. Higher ownership/proc/namespace/Signal0/provider
checks and operation/cleanup authority are unchanged. Actual new native backend
acceptance remains pending. [Implementation and evidence](../../harness/evidence/167-pidfd-signal-interruptions.md).

Owned-self-only signal stress reproduced 8,789 interrupted polls in 300,000 old
probes. A separate exact-helper run recorded 299,997 live results, 3 refusals and
11,593 interruptions. These artificial runs demonstrate a mechanism, not a
controlled benchmark, zero-refusal guarantee or cause of a historical daemon
failure. Deterministic bounds/event/error/fresh-frame tests and an actual owned
live/terminated-child pidfd control pass. Full race/vet and 67 Python tests pass;
after a review-found oracle correction, focused race passes in 2.061s. The test
now pins eight independently of the implementation constant. Both final independent
reviews find no unresolved blocker; original finding/control hashes are retained.

Source e00ef22's six original native report/checksum ZIPs verify all four compiled
preflight forms, wrong-digest/changed-plan/refreshed positives, three new Go groups
and exact proof flags on Windows/macOS/Linux AMD64+ARM64. All six native jobs and
assembly pass. Candidate binaries, full source and assembly archives were not
reread or independently executed in this inspection. [Original receipts](../../harness/evidence/167-166-native-receipts.json).

The parent CI snapshot is not final: 65 success / 4 failure / 2 running at
18:42:48 UTC across 71 jobs. Three original failed component archives are kept:
Docker signed-full daemon process probe; Podman ARM source-free forward terminal
publication gate; Podman AMD false-owner-detach initial-control assertion. Causes
remain unknown; intended work and cleanup/absence cannot be inferred. The fourth
failure is the required incomplete full-product gate. [Failure evidence](../../harness/evidence/167-166-failures.json).

Goal ACTIVE; full cross-platform release BLOCKED, all 80 aggregate gates pending.
Next: actual source-matched probe/backend observations and remaining common
Docker/Podman native/VM/WSL2 admission/recovery, full cancellation, explicit online
policies and limited real agents, trusted-app/migration faults, attack matrix,
six final packages/reproduction and final review. Runner/account choices stay
deferred. Same branch/draft PR #2; no merge or publication. No full-product ETA.

## Historical 166: check a saved coding-work plan before execution

Added `work-plan-check OWNER_PLAN EXPECTED_DIGEST`. It checks the saved canonical
intent and samples the existing initial signer/snapshot/change-plan/unused-patch
preflight, then stops before the runtime adapter. It consumes no stdin and prints
one fixed status line. No runtime/profile setup, image/platform/terminal check,
path reservation, patch, cached authority or backend grant follows. Every actual
run repeats all initial and final checks. Guard and execution preflight sources
are unchanged. [Usage](../../docs/WORK_PLANS.md).

Local full race passes (cmd 1.830s; unchanged packages cached), vet exits 0 and all
67 Python tests pass (12.096s). Three new test groups cover four command forms,
opaque Docker/Podman selectors, changed authority after a successful check,
existing/missing output paths, digest/cancellation and output failures. Native
six-target drivers require those groups and compiled check/refusal/restored-input
cases; primary and supplementary readers require the new exact-true evidence
flag. Fresh compiled native acceptance remains pending. Both final independent reviews find no unresolved defect. The
reviews and [phase evidence](../../harness/evidence/166-work-plan-preflight.md) record limits.

Source `1da1ec1` has passing statuses for six native CLI/core jobs and assembly,
Docker reviewed workspaces and PTY, publication, backend discovery and dependency
jobs. Two original native Linux supplements and both dependency ZIPs pass API
hash, bounded payload and exact-source checks. All eight saved-plan dependency
cases replay, including the new six-marker source-free root prelude. This is
component archive inspection, not independent native execution. The other four
native payloads, full source chunks and full assembly ZIP were not reread here.
[Dependency proof](../../harness/evidence/166-165-dependency-results.json).

Podman results remain separate: preserved original failures include two ARM
service-readiness refusals, an ARM source-free forward exec publication gate and
an ARM local-publication fault fixture's allocation/native-start prerequisite.
Their causes remain unknown and intended work is unqualified. Exact fixture
cleanup observations do not grant product cleanup authority. Original reports and
limits are in the [failure index](../../harness/evidence/166-165-failure-results.json).
Final source165 CI at 18:19:28 UTC: 66 success / 5 failure across all 71 jobs.
Four Podman failures and the mandatory full-product gate remain failed. See the
current CI snapshot linked from RELEASE_GATE.json.

Goal ACTIVE; full cross-platform release BLOCKED, all 80 aggregate gates pending.
Next: source-backed Podman diagnosis and common native/VM/WSL2 admission/recovery;
full cancellation; explicit online policies and separately limited real
Codex/Claude/generic agents; portable trusted-app/migration faults; full native
attack matrix; six final packages/reproduction and final review. Runner/account
choices remain deferred. Same branch and draft PR #2; no merge/publication.

## Historical165: closed custody diagnostics; six-native work plans verified

Added fixed first-failed custody labels while preserving every predicate, short
circuit, close point, original refusal class, zero error result and existing
budget. Docker now identifies which of6 daemon lifetime/mapping checks refused;
Podman retains closed session/native stages. No retry, cleanup or admission grant.
Independent7-source reviews validate27 ordered predicates/actions and reject
mutations. Local full race/vet/67Python pass. New source-free root controls and
required prelude marker are implemented; actual new root acceptance is pending.
[Implementation/reviews/limits](../../harness/evidence/165-closed-custody-diagnostics.md).

At source2b3b698 all six native jobs including Windows AMD64/ARM64 and primary
assembly PASS. Six original report/binary bundles, six original checksum receipts
and4 complete canonical source chunks pass API hashes, strict payload and exact
Git checks. All6 tables are rawA/B identical, filename-sorted UTF8/LF: native proof
for the producer format repair. Work-plan Go groups and4 compiled CLI forms pass
per target. One-copy supplements do not independently replay absentCLI/A/B copies;
full72MB assembly ZIP remains unread, but decodedlog6binary/sourcehash/footer
checks pass. [Native/API index](../../harness/evidence/165-164-native-results.json).

Both original dependency ZIPs verify all8 signed/legacy AMD64/ARM64 saved-plan
install/cache-miss cases, with canonical intent/digest/work-run, actualCLIbyte
binding, predecessor native prelude/network/channels and exact patch replay.
This is author archive inspection, not independent native execution or new165
root/provider qualification. [Original ZIP/results](../../harness/evidence/165-164-dependency-results.json).

Final source164 CI:67success/4failure. Three original Podman failureZIPs retained:
ARMdetach source-free finite native refusal; AMDsigned/legacy authority EOF
fixture failures with owner/runtime retained. Causes unknown; no cleanup/absence,
causal repair or whole-cohort pass. Fourth failure is required full-product gate.
[Final snapshot](../../harness/evidence/165-164-final-jobs.json). Earlier failures remain historical even when a job passes.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Next: actual new root/owner observations, common Docker/Podman/VM/WSL2 and recovery,
full active/unknown cancellation, online network policies and separately limited
real agents, portable trusted-app/migration faults, full native attack matrix,
six final packages/reproduction/review. Runner/account choices stay deferred.
Same branch/draft PR #2; no merge/publication authorized. No defensible full ETA.

## Historical164: saved work plans; native dependency cases verified

Added `work-plan`/`work-run` for exact public reviewed-work arguments and a
separately retained SHA256. Execution re-enters the existing dispatcher with
original context/input/output; all current authority/platform/guard/cleanup
checks remain. Save is syntax only; no cached authority, credentials, recovery
or backend/network grant. [Usage](../../docs/WORK_PLANS.md). Native new-source acceptance pending.

Local full race/vet and67 Python tests pass. Both bounded independent reviews
cover ten sources. Fixed missing primary-assembly native proof and mismatched
legacy/signed native fixtures. Native six-platform CLI cases now require exact
new PASS groups/proof, and existing8 dependency sessions use saved plans. All71
jobs and time bounds remain. [Implementation/findings/checks](../../harness/evidence/164-saved-work-plans.md).

Source49b67bb's two original native dependency ZIPs verify all8 signed/legacy
AMD64/ARM64 install/cache-miss cases: actual Node22/npm10, source/image/tool/binary
binding, original native prelude, network controls, channels and exact patch
replay. This is author archive inspection; no independent native re-execution or
new164 wrapper qualification. [Original ZIP/result index](../../harness/evidence/164-163-dependency-results.json).

Final source163 CI:64success/6failure/1skipped. Windows core/CLI/full uploads pass,
but supplementary checksums still fail and assembly is skipped. The earlier
newline-only fix was incomplete: Windows Path sorting also differs. Producer now
explicitly sorts filenames and writesUTF8/LF; strict reader/full packages remain.
New small original checksum/report uploads make future failures inspectable.
Actual Windows refresh pending. Other failures: Docker reviewed daemon custody
refusal on AMD capability and ARM socket-delete; Podman AMD source-free finite
terminal/native postgate; required full gate. Component causes unknown; no
cleanup/absence/causal repair/whole-cohort pass. [Final snapshot](../../harness/evidence/164-163-final-jobs.json).

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Continue all-six/Windows assembly and saved-plan native acceptance, common
Docker/Podman/VM/WSL2, full cancellation/recovery, online network policies and
separate limited real agents, portable trusted-app/migration faults, full attack
matrix and six final packages/reproduction/review. Runner/accounts remain deferred.
Same branch/draft PR #2; no merge/publication authorized. No defensible full-product
ETA. Avoid duplicate CI and repeated unchanged proof; prioritize usable product work.

## Historical163: offline dependency workflow; Windows transport repair pending

Added a runnable local npm dependency-install workflow inside the existing
private offline coding workspace: ordinary package install/use, subprocess and
reviewed edit/create/delete patch. Explicit private cache/config; lifecycle-hook
positive/suppression and offline cache-miss controls. No Go/runtime/secret-boundary
change. Two native Docker AMD64/ARM64 jobs add8 signed/legacy sessions, preserving
all69 old jobs (71 total). Actual new acceptance remains pending; no online,
Podman/VM/WSL2 or full-product qualification follows.

Read [163 implementation/review/evidence](../../harness/evidence/163-offline-dependency-workflow.md) and [runnable example](../../examples/dependencies/README.md).
Local process/evidence controls and host npm protocol smoke pass; host smoke is
not ANV admission or the actual Node22 image. Independent reviews fix exact-child
teardown/setup, strict deadline and read-before-inventory gaps. Fresh full local
results and exact review hashes are recorded with the checkpoint.

At e0203e4, four actual Linux/macOS small report/binary bundles and all4 canonical
source chunks pass official API bytes/SHA, exact checkout/tree, bounded payload
and full source-vs-Git verification. Both Windows core/CLI steps and original full
uploads PASS, but supplementary checksum checks FAIL and assembly is SKIPPED.
The new reader expectedLF while native Windows Python writesCRLF. Fixed exact
Windows LF-or-CRLF tables with A/B raw equality/all membership/hashes preserved;
18target/ending controls pass. Actual Windows refresh remains pending. Original
oversized Windows bundles were not read; no all-six/whole-cohort pass.
[Source162 artifact inspection](../../harness/evidence/163-162-native-results.json). Final source162 CI is64success/4failure/1skipped: two Windows supplement
failures, an AMD signed-detach source-free lifecycle failure and the mandatory
full-product gate; assembly is skipped. No whole-cohort pass.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Next: all-six Windows/assembly refresh, actual dependency workflow acceptance,
network policies/separately limited real agents, common Docker/Podman desktopVM/
WSL2 and full cancellation/recovery, trusted-app/migration faults, complete native
attack matrix and final six packages/reproduction/review. Runner/account choices
remain deferred. Same branch/draft PR #2; no merge/publication authorized.
No defensible full-product ETA yet. Avoid duplicate CI/repeated old proof;
prioritize usable product work and diagnose failures without relaxing guards.

## Historical162: inspectable native artifacts; source161 PTY cases pass

Added bounded supplementary native report/binary bundles and complete indexed
source chunks so32MiB-limited readers can inspect evidence. Original full uploads,
all six native/assembly checks,69 CI jobs and time bounds remain. No Go/runtime
or sandbox boundary change. New transport's actual hosted acceptance is pending.

Local58 Python tests pass; final literal fingerprint change also passes11
completion tests. Both eight-source bounded reviews record fixes for source-part
API pinning, directory PAX, bounded ZIP reads and source-test freshness. Original
controls/hashes are retained. Read [162 evidence](../../harness/evidence/162-native-artifact-inspection.md) and [inspection instructions](../../docs/NATIVE_ARTIFACT_INSPECTION.md).

Source0100041 finishes64success/5failure. All12 new signed/legacy LinuxAMD64/ARM64
PTY rejected-result cleanup cases pass; eight original positive/failure ZIPs,
API hashes, source/tree and unchanged protected-receipt replay are retained.
Configured125/130/255 inputs are not independent numeric guest-status receipts.
Six native core/assembly statuses pass, but their oversized bundles remain unread.
Four failures: ARM publication and ARM PTY cancellation service readiness,
AMD PTY source-free finite native-session refusal, AMD finite initial unpause.
Causes unknown; no absence/cleanup, causal repair or whole-cohort pass. Fifth
failure is the mandatory full-product gate. [Source161 results](../../harness/evidence/162-161-native-results.json).

Next: inspect new native evidence, diagnose these prerequisites, continue usable
coding workflows: common Docker/Podman desktopVM/WSL2, full cancellation/recovery,
dependency/network policy and separately limited real agents, portable trusted
application/migration faults, complete native attack matrix and six final packages.
Avoid duplicate CI/repeated unchanged proof; prioritize product implementation.
Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.
Same branch/draft PR #2; no merge/publication authorized. Runner/accounts deferred.
No defensible full-product ETA yet.

## Historical161: terminal rejected-result cleanup; native acceptance pending

Integrated PTY agents with a genuinely terminal125–255 status can now consume
the existing exact pause/seal/cleanup capsule while still refusing files/status/
patch. Joined actors, checked restoration, real terminal ACK/post-native gates,
same mutex and original context remain mandatory; execution stays blocked.
Live guest bytes were already streamed and cannot be recalled. Active/unknown/
detach/hangup cleanup authority is unchanged. Finite/default Docker preserved.

Local full race/vet/48Python and both final16-source bounded reviews pass.
Four new signed/legacy AMD64/ARM64 shards add12 configured high-code cases,
preserving65 existing jobs (69 total) and900s/45m caps. Native acceptance pending;
configured125/130/255 are not independent numeric guest-status receipts.

Sourceae9f453 finishes60success/5failure. Six native driver logs record the new
multi-original controls and success; assembly logs/status pass. Actual checkout/
full-tree equality checked.109–111MB native/69MB assembly bundles exceed the32MiB
reader limit and were not inspected, so no new packaged-byte proof is claimed.
Four original component failure ZIPs are retained: service readiness, finite
authority EOF fixture, PTY initial resize, PTY finish refusal. Causes unknown;
the fifth failure is the full-product gate. No whole-cohort/current161 pass.

Read [161 evidence](../../harness/evidence/161-terminal-rejected-cleanup.md). Goal ACTIVE; full cross-platform release BLOCKED/all80 pending.
Same branch/draft PR #2; no merge/publication authorized. Runner/accounts deferred.

## Historical160: multiple-original migration; cleanup component verified

Added explicit `migrate-many`:2–16 originals, one encrypted generation, strict
duplicate/casefold-name refusal and bounded canonical objects. Every original
stays unchanged and excluded by path/native identity/raw copy through backup,
rotation, recovery and signed projection. Single-original format stays compatible;
no automatic precedence, rebind or host/agent execution fallback is added.

Local race/vet/45Python pass. Fresh six-native CLI migration/lifecycle/union
projection acceptance is pending. A local candidate build correctly refused the
dirty checkout before new CLI cases; no guard was waived. Both bounded reviews
are recorded with exact source hashes in [160 evidence](../../harness/evidence/160-multiple-originals.md).

Sourcea2e0ef8 finishes62success/3failure. All12 rejected-range cleanup CLI cases
pass on native AMD64/ARM64, with original4feature+2failure ZIPs/API hash/source/
full-tree/log/unchanged strict receipt checks retained. Configured125/130/255 are
not independent numeric guest-status receipts. Both failures precede intended
finite work (ARM service GET timeout; AMD retained native lifetime), plus required
full-product gate. Causes unknown; no whole-cohort/current160 qualification.

Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate pending. Same
branch/PR #2; no merge/publication authorized. Runner/account choices deferred.

## Historical159: finite rejected-result cleanup; native acceptance pending

Implemented a finite-agent-only cleanup path for genuinely terminal results
outside0–124. All original native/ownership/pause/seal/delete checks remain;
the result is refused with no guest output/status/files/patch. PTY, active/unknown
cancellation, seeds and accepted result range remain unchanged. No new portable
or public backend qualification is claimed.

Final local full race (guard101.768s), vet0 and45Python/5.634s pass. Independent
19-source reviews fix a receipt binding gap and a structural-checker projection
gap; original boundary hashes/digest remain pinned. Native new-feature acceptance
is pending; four new shards add12 cases, preserving the previous61 jobs (65 total).
Configured fixture codes125/130/255 are not independently observed guest statuses.

Previous2f934a6 CI is final57success/4failure: one Docker ARM custody prelude,
one Podman PTY ARM frozen-archive prelude, one finite ARM native postgate prelude,
plus the required incomplete full-product gate. Three original failure ZIPs and
source/full-tree/hash checks are retained; exact causes remain unknown.

Read [159 evidence](../../harness/evidence/159-current-workflow.md) for implementation, findings, reproducible checks and remaining
work. Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates
pending. No merge or publication authorized. Runner/account choices remain deferred.

## Historical158: native recovery passes; prerequisite failures preserved

At source4fdca57 both actual native cleanup-only owner recovery jobs and all4
pending-policy retained-refusal jobs pass;9original ZIPs/source/size/hash/strict
report checks are retained. Final61CI is57success/4failure:3PTY jobs fail older
readiness/finite-exec prerequisites before their intended cases, plus requiredfullgate.
Exact causes remain unknown; no cleanup/absence or causal-repair claim is made.

Added closed GET/readiness/finite-exec diagnostics, preserving all calls, bounds,
refusal classes, partial results, ACKs and cleanup gates. Early error-chain risk
fixed; both five-source reviews and local race/vet/42Python pass. Native new-source
refresh pending. Read [158 evidence](../../harness/evidence/158-current-workflow.md). Goal ACTIVE; full cross-platform release BLOCKED/
all80aggregate pending. NativeVM/WSL2/online/fullactivecancel remain required.

## Historical157: explicit cleanup-only owner recovery

Implemented work-recover with explicit private state/profile/image/transaction,
native-root Linux fence and unchanged unspent normal-seal recovery authority.
No active/pending/unknown/spent or begun-deletion recovery, result or retry grant.
Native cases preserve old internal recovery and add canonical CLI lease refusal,
post-close success, spent refusal and pending-policy/native-retention checks.

Local full race/vet/42Python and both final16-source independent reviews pass;
report-chain/empty-channel issues are fixed. New native CLI qualification is
pending. Previous d136CI finishes60component successes/1required full-gate failure;
all6finite authority cases/4original ZIPs are verified. Read [157 evidence](../../harness/evidence/157-owner-cleanup-recovery.md) and current
review brief. Goal ACTIVE; full cross-platform release BLOCKED/all80 pending.

## Historical156: finite workflow passes; authority checks added

Source0ee7357 finishes56componentjobsPASS/1required-full-product-failure.
Fourteen original finite ZIPs/source/size/hash checks retain all16direct and16CLI
normal cases, both recoveries and4strict cancellation retained-refusals. These
are scoped native Linux components, not public/full-cancel/full-product admission.

Added4actual finite owner authority shards/6cases: verified pipe ordering pauses
publication before synthetic plan/signer mutation; exact output/refusal/no patch,
normal done/resources/originals remain required. Production runtime unchanged.
Local race/vet/39Python pass; both final11-source reviews match with no remaining
finding. New native acceptance is pending. CI now61jobs. Read [156 evidence](../../harness/evidence/156-finite-progress.md) and the current review brief.
Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.

## Historical155: live CI progress and review priorities

At source0ee7357, all four new finite cancellation jobs and both recovery jobs
report success; all six native CLI/core targets and assembly report success.
The 10:16UTC snapshot is35success/21running/1required-full-product-failure
across57jobs. Eight finite normal shards remain running. Original new artifacts
are not yet inspected; no complete cohort, public/full-cancel or release claim.

The implemented finite offline owner workflow still needs authority/unknown
checks and active cancellation/recovery. VM/WSL2, portable trusted-app injection,
dependency/network/auth/online agents and final release artifacts remain required.
Read [155 progress](../../harness/evidence/155-progress.md) for what exists, actual blockers and what reviewers should prioritize.
Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates pending.

## Historical154: bounded normal shards and finite cancellation checks

All16direct/16CLI/2recovery cases are preserved in separate900s normal contexts;
source153's paired8transaction jobs hit that cap after10completed pairs. Four
new actual finite SIGTERM shards require a live exact guest, post-write marker,
closed observer handles, original owned CLI signal, real empty stdout+stderr EOF,
canonical refusal/no patch and strict post-checker native pending retention.
Production runtime unchanged. Native split/cancel acceptance is pending.

Local race/vet/37Python and12-file independent reviews pass; CLI journal-path
finding fixed. The explicit optimized guard adds independent hardening; the old
transitive guard already rejected fresh-O. Final153CI49jobs43success6failure:
all22ordinary pass,PTY19/20 with unknown ARMsigned-authoritypreREADY refusal,
4finite900s failures and mandatoryfullgate. Original5ZIPs are retained.
Read [154 evidence/reviews/reproduction](../../harness/evidence/154-finite-owner-cancellation.md) and [current review brief](CURRENT_STATUS.md).
Goal ACTIVE; release BLOCKED/all80aggregate pending. Fullcancel/public/nativeVM/
WSL2/online/finalrelease remain required. Same branch/draftPR2; no publication.

## Historical153: finite owner edit/test/patch workflow implemented

Explicit profile/private-state work-changes and signed project-work-changes now
run the finite Podman workflow with empty guest stdin. Verified normal cleanup
precedes bounded captured output; unchanged owner signer/snapshot/plan checks
precede patch export. Output is untrusted/non-atomic and may precede a later
owner-authority refusal. Guest7 saves a valid patch and ANV exits1. No new
cancel/unknown/recovery authority or Docker fallback; native-root Linux only.

Added16actual canonicalCLI cases alongside all16direct cases and both recoveries,
with guestEOF/heldownerpipe/raw output/hash/status/independentpatch/nativejournal/
original/resource checks. Native CLI qualification is pending. Local fullrace/vet/
32Python and12-file independent reviews pass; receipt-integrity finding fixed.
Source152all6native/assembly,20PTY,6finite/publication4pass; final49jobs47success/
2failure includes requiredfullgate and ARMmanaged oldcommand124unknowncreate.
Read [153 implementation/reviews/reproduction](../../harness/evidence/153-finite-owner-workflow.md), [finite usage](../FINITE_PODMAN_WORKFLOW.md)
and [current review brief](CURRENT_STATUS.md). Goal ACTIVE; release BLOCKED/all80aggregate
pending. Fullcancel/public/nativeVM/WSL2/online/finalrelease remain required.

## Historical152: hangup cases pass; native test ordering repaired

All4actual151 Podman hangup retained-refusal cases pass on signed/legacy AMD64/
ARM64. They correctly keep restoration unavailable, terminalEOFfalse, captured
prefix incomplete and cleanup/public/fullcancel false. Five original ZIPs,
source/size/hash checks and the separate ARM64 lifecycle prerequisite failure
are retained. Other151 jobs remain running at the recorded snapshot.

Native LinuxAMD64 core failed the new local hangup primitive; assembly skipped.
Local reproduction exposes a sampling race: read refusal can precede terminal
loss. The test now requires exact owned-input EIO before testing restoration
failure, with deadline refusal and better protected child diagnostics. Runtime
bytes unchanged. Final1000local iterations and5race iterations pass; full race/
vet and bounded independent reviews are retained. New hosted core proof pending.
Read [152 evidence/reviews/reproduction](../../harness/evidence/152-workflow-progress.md) and [current review brief](CURRENT_STATUS.md).
Goal ACTIVE; release BLOCKED/all80aggregate gates pending. Fullcancel/public/
nativeVM/WSL2/online work remains. Same branch/draftPR2, no merge/publication.

## Historical151: native detach passes; terminal-hangup checks added

Source150 all16PodmanPTY jobs pass, including4new detach and4SIGTERM retained
negatives;6native CLI/core targets/assembly and both Docker workflows pass.
PublicationAMD64exec fails before its intended fault cases at container-start;
cause unknown. All6finite/recovery jobs pass. Original23ZIPs/source/diagnostics
and45-job final snapshot are retained; no green
cohort/full-product claim. Earlier failures retain their separate unknown causes.

Added4actual owned-terminal hangup negatives. Missing terminal requires original
slaveEIO/restoration unavailable/terminalEOFfalse/incomplete captured prefix,
protected joined refusal/no patch and strict pending native retention. Runtime
bytes unchanged. Local race/vet/32Python and final focused controls pass. Review
caught/fixed an impossible printed diagnostic expectation. New native hangup
acceptance is pending. Read [151 evidence/reviews/reproduction](../../harness/evidence/151-terminal-hangup.md) and
[concise current review brief](CURRENT_STATUS.md). Goal ACTIVE; release BLOCKED/all80aggregate
gates pending. Fullcancel/public/nativeVM/WSL2/online remains unfinished. Same
branch/draftPR2; no merge/publication or reliable full-product ETA.

## Historical150: explicit owner detach; native acceptance pending

Implemented local Ctrl-P/Ctrl-Q abort in the experimental Podman PTY input pump:
sticky closed refusal, joined IO/restoration, no result/patch and retained state.
Normal input/byte bounds remain; unsubmitted bytes are discarded on abort and
keys cannot interrupt an earlier blocked write. Four new actual detach shards
reuse strict retention proof after a protected live-child ACK; no process signal.
Local race/vet/32Python and independent review pass; native detach is pending.

At149 all4SIGTERM retained-refusal jobs, all8normal/authorityPTY jobs and all22
ordinary jobs pass. Finite/recovery5/6: ARM64legacy fails old forward command1
before Work, after terminal ACK, cause unknown. Original18ZIPs/source/diagnostics
are retained. Read [150 evidence, reviews and reproduction](../../harness/evidence/150-owner-detach.md).
Goal ACTIVE; release BLOCKED/all80aggregate gates pending. Same branch/draft PR2;
no merge/publication. Full cancel/nativeVM/WSL2/online scope remains unfinished.

## Historical149: native Podman workflow passes; SIGTERM tests pending

At source148 all14native Podman work shards pass:16finite cases,8normal PTY,
6plan/signer refusals and2cleanup-only recoveries across AMD64/ARM64. A separate
ARM64 Docker reviewed-workspace test refuses running custody before READY;
its exact cause is unknown. Original ZIPs/source/diagnostics are retained.

Added four actual SIGTERM retained-refusal shards with an owned unreaped child,
real bounded stderr EOF, exact diagnostic TX, strict retained namespace/native
identity proof and no administrative teardown. A passing negative preserves the
private fixture and keeps normal qualification/exact cleanup/public/full-cancel
false. Runtime bytes are unchanged. Local full race/vet/32Python and ten process
controls pass; two independent reviews' findings are fixed. Native SIGTERM
acceptance is pending. Read [149 evidence/reviews/reproduction](../../harness/evidence/149-owner-cancel-retention.md).
Goal ACTIVE; release BLOCKED/all80aggregate gates pending. Same branch/draft PR2;
no merge/publication. Full cancellation/nativeVM/WSL2/online scope remains pending.

## Historical148: bounded DELETE response wait; native repair pending

Container removal now uses its existing10second request context instead of a
separate3second response-header cutoff. Other operations keep3seconds; request
and normal cleanup contexts remain10/25seconds. Authentication, receipts,
native retirement, joins and no-retry rules are unchanged.19 new synthetic
input cases/full race/vet/32Python pass; revised native acceptance is pending.

At147 all4authority shards pass6 actual plan/signer refusals on both architectures;
all22ordinary jobs pass. Finite4/6 and normalPTY2/4 remain incomplete. Three ARM
Work cases still fail DELETE transport timeout; AMD64signedPTY separately refuses
before READY with unknown cause. All14originalZIPs and exact source are retained.
Read [148 implementation, reviews, results and reproduction](../../harness/evidence/148-delete-exchange-budget.md).
Goal ACTIVE; release BLOCKED/all80aggregate gates pending. Public/full-cancel,
nativeVM/WSL2/online/full-product scope remains unqualified. Same branch/draft
PR2; no merge/publication or reliable full-product ETA.

## Historical147: plan/signer refusal checks; latest native failures retained

Added actual CLI post-run plan/signer-change refusal cases on both Linux
architectures. They require genuine guest completion and exact product cleanup,
then owner exit1 with no patch or success/status text. Original normal shards
remain required. Runtime/CLI/transport/cleanup bytes are unchanged. Local full
race/vet/32 Python controls and58 independent extracted controls pass; new native
authority acceptance is pending.

The146 cohort finishes26/33 jobs successfully:20/22 ordinary,4/6finite/recovery,
2/4 actual owner-CLI PTY. Three new signed Work cases refuse container DELETE
transport timeout with outer cleanup context active; cause remains unresolved.
Other failures are an old lifecycle prelude, old publication forward command124,
and Go setup before product tests. Original ZIPs and exact source are retained.
Read [147 evidence/reviews/reproduction and next work](../../harness/evidence/147-owner-refusals.md).
Goal ACTIVE; full release BLOCKED/all80 aggregate gates pending. Public Podman
admission, full cancellation, native/VM/WSL2 and online scope remain unqualified.
Same branch/draft PR2; no merge or publication, no reliable full-product ETA.

## Historical146: experimental Podman owner CLI; native CLI checks pending

Implemented explicit `--podman-profile` plus mandatory `--runtime-state` for the
two reviewed-change PTY commands, using the existing terminal actor and owner
publication checks. Known guest status is returned only after full normal
termination/restoration/cleanup; failure returns no patch and may retain a
running offline guest/public source/resources. Callable experimental code is
not qualified public admission. Docker defaults remain unchanged.

Prior source e2ba7d4 passes all 10 private normal shards: 16 finite cases, 8 PTY
cases and 2 cleanup-only recoveries. A separate ARM64 baseline still fails after
terminal ACK; cause unknown. New actual owner-CLI normal/failure qualification
is pending. Local full race/vet/32 Python controls pass; two bounded independent
reviews have no remaining confirmed finding after fixes. Read [146 implementation,
evidence, reviews and next steps](../../harness/evidence/146-owner-workflow.md).
Full goal ACTIVE; release BLOCKED/all 80 aggregate gates pending. No full-product
ETA is supportable. Same branch/draft PR2; no merge or publication.

## Historical145: native failure boundaries and failed-case stop

Source144finishes22/22ordinaryjobs,4/6finite/recovery and2/4newPTYshards;
full-product gate fails as required. Both ARM64 finite shards run4cases each,
all8 fail exact cleanup unknown; original ZIPs/digests retained. Signed PTY has
distinct AMDpre-terminal/ARMpost-seal-delete unknown outcomes. No patch/cleanup
or public/full-cancel qualification follows.145 preserves closed lower stages
and original failure classes, samples context status before cancellation, and
stops fixture transactions after the first failed case while all4 remain required.
All provider/IO/cleanup predicates/budgets/joins/no-retry rules stay unchanged.
Read [145 evidence, reviews, reproduction and remaining work](../../harness/evidence/145-native-failure-boundaries.md).
Earlier143 PR4/4PTY/8normalcase proof/data review remains historical in144;
new145 native results are pending. Full goal ACTIVE/releaseBLOCKED/all80pending.

Updated 2026-12-03, 07:23 UTC. Prepared for independent ChatGPT/Codex review.

## Historical142 implementation checkpoint before native results

Private Tty IO/resize/terminal/normal teardown is now integrated; actual four-job
native acceptance is pending. Static actor/fixture findings are fixed, full local
race/vet/Python controls pass, and all unsupported/public/full-cancel scope remains
explicit. Read [142 implementation and limits](../../harness/evidence/142-interactive-podman-implementation.md). Atcf327a5 finite Work has
16project positives+AMD64 recovery (5/6shards); ARM64 recovery prelude DELETE
transport remains unknown. Whole component/full release stay unqualified.

## Earlier141 checkpoint (historical)

At01a413b all22 ordinary jobs pass; new finite Podman Work has4/6 passing shards,
11 project positives and2 actual fresh-process recovery positives. AMD64 signed
failed initial start/custody; ARM64 legacy failed the existing lifecycle prelude.
Both causes remain unknown, with exact profiles retained. Whole-component and
public Podman admission remain unqualified. [141 evidence and limits](../../harness/evidence/141-native-results-and-diagnostics.md)
preserve all six ZIPs, verified digests, case times and independent diagnosis.

The new source adds closed diagnostic labels only; reviewed predicates/order/
deadlines/cleanup/error classes stay intact. Hosted diagnostic results are pending.
Full release remains BLOCKED/all80 pending; interactive139 is preserved locally.

## Earlier140 checkpoint (historical)

Both8173621 new Podman jobs hit the shared900s suite context after11 complete
project cases across the two architectures. Remaining cases and fresh-process
recovery remain unqualified; failed profiles/unknown receipts are retained.
Original ZIPs, exact times, digest checks and limitations are preserved in
[140](../../harness/evidence/140-native-work-sharding.md). The revised fixture uses legacy/signed/recovery shards on each
architecture with all existing action/process/job limits and product bytes
unchanged. All six jobs must pass; results are pending. Interactive139 work is
preserved locally while this failure is resolved. Full release remains BLOCKED.

## Earlier component checkpoint before new Work failure (historical)

At source8173621 all22 ordinary CI jobs pass, including six native core/build
pairs/assembly, both backend jobs, both existing PTY/reviewed Docker workflows,
unit/source/Docker checks and four publication shards. The refreshed11-artifact
proof passes exact source/build relationships,16 legacy PTY cases,42 reviewed
cases and16 separate patch replays. This is implementation-author replay with
unchanged independently reviewed verifier rules, not fresh independent replay.
The two new finite Podman Work jobs are still running; no new Work qualification
or full-product gate is granted. Private interactive terminal integration is now
under implementation in the uncommitted tree; it is not part of source8173621.

## Current Podman implementation checkpoint

Phase138 implements a private finite source/edit/test/reviewed-patch collection
flow with product-owned teardown and unspent-seal cleanup-only recovery. Local
full race checks pass; review findings on retirement/ancestry revalidation and
diagnostics are fixed. Actual native AMD64/ARM64 acceptance is pending in the new
workflow. [Live run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47013684539); [captured job receipts](../../harness/evidence/138-hosted-in-progress.json). Native LinuxAMD64/ARM64 and macOSARM64, both unit jobs and contract integrity have passed in this initial capture. Other jobs remain running, with the full-product job failing as required. Read [138 implementation, findings and reproduction](../../harness/evidence/138-implementation.md).

Public Podman admission, interactive PTY and active-cancellation cleanup remain
unfinished. All80 aggregate full-product cells remain pending; release BLOCKED,
goal ACTIVE. New source requires fresh affected native/artifact proof; e04b1c8/137
below remains historical verified evidence. No reliable full-product ETA exists.
No merge/publication. Keep this branch and draft PR2.

## Latest verified coding workflow milestone

Sourcee04b1c8 passes all22 ordinary CI jobs, including both normal Podman jobs,
six native core/build jobs and assembly, both42-case reviewed-workspace and
16-case legacy PTY jobs, ordinary Docker/unit/source checks and four publication
shards. The refreshed11-artifact proof pins exact source/build pairs/manual CLI
and canonical Linux workload bytes, with16 safe patch-tree replays. The verifier
rules are unchanged from independent135 review; this new data replay is by the
implementation agent, without claiming a fresh independent replay. Read [137](../../harness/evidence/137-current-workflow-and-integration.md).

The full-product gate still fails all80 pending aggregate requirements. Earlier
94db Podman and9f/8a ARM pre-tool failures remain unexplained and preserved;
passing this run is not a causal repair or long-term reliability proof. The closed
diagnostics stay in place. This is a native Linux Docker component milestone.

Early backend/security reviews now define the integrated Podman Work path:
reuse owner/Stage/transport/custody; add cancellable stream/PTY and product-owned
teardown/cleanup-only recovery under a finite joined-action seal. Unknown actions
stay unresolved/no retry; active cancellation cannot be counted as cleanup until
qualified. The plan is not implementation or public admission. Podman Work and
required VM/WSL2/native/online/trusted-injection/package/final-review work remain
unfinished. Goal ACTIVE/full release BLOCKED. No merge/publication.

## Historical first hosted result (superseded above)

At `55a24c5`, all six native core/build jobs and assembly, both legacy Linux
Docker PTY jobs, Docker isolation, Linux/macOS unit/scan, contract and both
backend jobs pass. These are job receipts; a fresh downloaded candidate-byte
proof has not been assembled. All four publication shards now also pass; their
earlier running snapshot is preserved. The full-product gate correctly fails.

Both new native reviewed-workspace jobs pass actual root UID65534 present/empty/
absence/type and owned-handle/pidfd/closed-stdio primitive groups, then fail the
synthetic capability check with a generic guard refusal. Both reports are false,
with zero project cases. Exact refusal branch is still unknown; no whole-workflow
or failure-time cleanup qualification follows. Original ZIP digests/source and
prelude links are checked and preserved in [127](../../harness/evidence/127-first-hosted.md).

The next change adds49 fixed diagnostic labels to formerly bare native errors.
Independent diff review confirms every condition, command, deadline, policy,
success path and cleanup operation is unchanged. Focused race tests pass. Fresh
hosted diagnostic results remain pending; no guard is weakened to make CI pass.

The complete reviewed sandbox text workflow is implemented experimentally:
`work-changes`, `work-changes-pty` and both signed `project-` forms, plus a
synthetic `backend-check-changes`. Original supervisor-held tmpfs custody and
bounded native candidate reads distinguish absence from sockets/IO errors;
freeze/identity/close/cleanup and owner-plan checks withhold unsafe patches.
No project key, agent host mount/socket, proxy, online policy or host patch apply
was added. This first path requires an explicitly root-run native Linux
AMD64/ARM64 operator and protected default rootful Docker. Other required
platform/backend paths remain unfinished and refuse.

Local Go1.27.4 race/vet/build passes, including20 closed CLI authority/status
cases;23 Python proof/archive/contract tests pass. Read-only early and final
review126 preserves original findings and corrected controls. Five harness groups
include actual complete pipe/PTY transcripts and failed publication write/sync/
close tests. UID1000 local execution cannot qualify root Docker/UID65534 positives.
The new two-architecture hosted workflow is runnable, with21 real synthetic cases,
canonical candidate builds, actual Go create/edit/delete/tests, separate Git apply,
root primitive controls, paired FD exposure controls, live writer freeze/resume,
original retention and exact resource/terminal restoration. **Latest actual results are summarized above; combined two-architecture
qualification remains incomplete.** Read [126](../../harness/evidence/126-implementation.md).

Historical332e401 manual six-native and16 candidate-byte PTY results remain
[123](../../harness/evidence/123-native-manual-and-pty.md). Current common Work/CLI/stage changes require fresh six-native,
legacy Docker/PTY and new-root-flow qualification; historical verified flags are
not carried forward. The three prior Podman attempts remain failed, with exact
causes unresolved in123. No unknown allocation is retried or adopted.

Goal ACTIVE; full release BLOCKED/all80 mandatory cells pending. Common Podman
Work/recovery, native/VM/WSL2 equivalence, portable trusted injection, explicit
dependencies/network, separately limited real Codex/Claude/generic agents,
packages and final attack/review gates remain required. Runner/account choices
are deferred until needed. Keep this branch and draft PR #2; no merge, publication,
external post or force push is authorized. There is no reliable full-product
completion date yet; the next checkpoint is actual native acceptance.

Branch: `feat/anv-v0.1-verification`; [draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).

## What actually works

| Area | Implemented and verified scope | Important limit |
| --- | --- | --- |
| CLI/vault/migration | Six native Windows/macOS/Linux AMD64/ARM64 core suites; common dotenv, private encrypted storage, retained originals, migration/archive/rotation/recovery and signed projection controls | Full native product gates include additional unfinished behavior; WSL2 and portable trusted-app injection remain incomplete |
| Manual reviewed text changes | New plan/export and signed forms pass six native CLI/Git/core/build suites, including nested/empty creates/deletes, all-authorized deletion and key/error refusals | Quiescent separate owner copy; original executable modes unverified; native Linux Docker text flow now has42actual candidate-byte cases; broader platform/backend scope remains incomplete |
| Offline Docker workspace | Selected-source stream edit/test/manual-patch flow; synthetic isolation, signed projection, signals and transaction recovery tests | Native Linux Docker only; existing selected text paths |
| Interactive Docker workspace | At332e401, all16 dedicated AMD64/ARM64 PTY cases pass: input/resize/interrupt/subprocess, legacy/signed edit/test/patch, actual signed runtime-state use, cancellation/error/EOF/unsafe-output refusal, exact terminal restoration and cleanup | Guest completion stays unverified; actual detach returns an error/no patch; successful portable detach export is unqualified |
| Native development artifacts | Ate04b1c8, six native build pairs, exact source archives/assembly and Linux PTY/reviewed-workflow candidate-byte equality checked | No new all-target independent cross-host claim; final packages remain pending |
| Podman | Internal service, custody, protocol, journal-model, finite-exec/archive and scoped publication components have recorded native tests | Public Podman coding workflow/recovery/auth/online admission remains disabled |

Current component evidence: [137](../../harness/evidence/137-current-workflow-and-integration.md).
Historical evidence: [actual PTY results](../../harness/evidence/117-native-pty-summary.md),
[artifact proof/replay](../../harness/evidence/118-verification.md),
[full gate](../../RELEASE_GATE.json), [mandatory contract](../../harness/COMPLETION_CONTRACT.json).
All 80 full-product cells remain pending because each cell aggregates requirements
beyond these component results. This is not a claim that no code works, or that
the full product is nearly complete.

## Historical CI, without inflating the claim

At `8d9f6d7`, all six native jobs/assembly, both unit/source-scan jobs, full Docker
isolation, two backend jobs and four publication shards passed. Full-product
completion failed for the 80 unfinished requirements. Fifteen downloaded ZIPs,
source/checksum/build pairs, 32 publication cases and 16 PTY cases were verified;
standalone offline replay also passed.

At `27950d8`, as of the timestamp above, the repeat six-native jobs/assembly,
unit/source-scan jobs, Docker isolation, both PTY jobs, both backend jobs and three
publication shards passed. AMD64 exec publication was still running. Full-product
completion remained red. These newer job statuses are not a new downloaded
artifact proof. [Native run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282779),
[Docker/unit run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282776),
[PTY run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282777),
[publication run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46935282785).

## Problems found, and their disposition

1. First real PTY acceptance missed a resize. The supervisor now refreshes only
   its exact owned Docker client; the fixture paces queries instead of flooding
   them. Corrected native acceptance passes. The exact original installed-client
   cause was not proved; do not claim the combined fix identifies one sole cause.
2. The first detach test expected successful export, but the real client returned
   an error. ANV correctly refused a patch. The fixture and docs now distinguish
   the observed abort from unverified successful detach behavior.
3. Review found evidence-validator schema/phase holes and a hypothetical
   zero-detach ordering gap. The offline checker was corrected with25 targeted
   controls; the production harness now requires exact exec-start/final-pause/death
   ordering. A successful detach was not observed and remains unqualified.
4. The PTY harness used a different build recipe from native packaging. The
   distinction remains historical118. The recipe is now corrected, and123
   verifies actual PTY/native candidate-byte equality on both Linux architectures.
5. Early review found the proposed full-directory export cannot prove deletion:
   pinned Docker/Moby can silently omit a socket and still finish a valid TAR.
   That mode stays disabled. Review122 also finds HTTP setup ENOENT and missing
   candidate errors can be indistinguishable. The reviewed next proposal uses
   original native tmpfs handles and raw bounded candidate reads instead.

6. The new CLI test generated a key beneath generic TempDir permissions. Local
   restrictive umask hid the mistake; hosted022/privacy checks refused. Public
   vault-init setup repairs the test, and six native reruns pass121/123. Production
   private storage was not relaxed.
7. New offline-checker review reproduced token-anywhere manual CLI proof and
   accepted failed-build-record gaps. Exact candidate/argument/digest/Git/negative
   relationships and typed successful builds now refuse those corruptions. Full
   nine-role replay and independent controls pass123; initial failures remain.
8. Current three Podman attempts remain red with unknown precise causes. Request-
   write tracing is not a submission receipt; null mutation trace is not proof of
   no read-only service calls. Add bounded stage/error diagnostics next while
   preserving unknown-create/no-retry/retention and all existing bounds.

Original failed runs remain in [115](../../harness/evidence/115-initial-native-summary.md).
Review findings/fixes are in [117](../../harness/evidence/117-backend-evidence-review.md)
and the [119 backend design review](../../harness/evidence/119-backend-reviewed-text-design.md).
Earlier owner-reported usage-policy notices have no available diagnostic; no
cause is invented. They are not the current implementation prerequisite.

## Where the execution process can be faster

The work has progressed through many small reviewed components. Repeated CI and
bespoke evidence cycles have delayed broader integration. That granularity and
maintenance burden deserve review; a passing internal component is not a usable
end-to-end product milestone.

At `27950d8`, relative to the merge base with `origin/main`, textual additions
include 521,899 lines across 982 evidence files, versus 18,892 lines across 123
`cmd/` and `internal/` application/test files. Binary evidence is not included in
these line totals. This is a repository-size observation, not a measurement of
time spent or proof that a particular security check is unnecessary.

Concrete improvements to apply:

- Implement a whole usable flow per phase after early design review, with a
  concrete acceptance matrix. Avoid declaring a model-only API a product success.
- Build and test the actual candidate recipe from the start, instead of creating
  a second recipe and qualifying its relationship later.
- Reuse verification machinery with explicit source/scoped manifests; preserve
  historical proofs without copying another large verifier for every minor step.
- Report routine progress in the PR, and batch repo summaries at milestones.
  Documentation-only status commits may use `[skip ci]` after confirming operative
  source is unchanged. This avoids cancelling/restarting long jobs. Product,
  security, harness and build changes still require their applicable full checks;
  no required release gate is waived.
- Keep remaining Podman proof work on its required dependency path, while finishing
  the immediately usable coding workflow. The full cross-platform contract remains
  mandatory; a Linux milestone cannot complete it.

## Next implementation and review targets

1. Diagnose the actual94db Podman AMD64 frozen-alias prelude refusal; preserve
   original failed ZIP/unknown completion and keep the intended negative unqualified.
2. Join existing Podman transport/custody/journal components into a whole usable
   coding flow with stream/PTY, reviewed create/edit/delete, exact cleanup/recovery
   and actual positive/negative tests. Avoid another isolated model-only layer.
3. Preserve the verified native Linux Docker workflow and reusable11-artifact
   proof while extending required native/VM/WSL2 paths.
4. Continue portable trusted injection, dependency/network/limited real-agent
   sessions, packages and final full-product review. Runner/account decisions
   remain deferred until needed; no real credentials are requested now.

Please review the authority/error contracts and prioritization, not just green
job counts. Suggest smaller safe implementation paths or redundant work to remove.
Do not treat a fixture repair, unrun test, source lookup, mock or cross-build as
actual platform/backend acceptance. There is no reliable full-product completion
date yet; major integration work and real platform/account acceptance remain.
