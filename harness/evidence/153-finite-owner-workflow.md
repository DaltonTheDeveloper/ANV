# 153 usable experimental finite owner workflow

Goal active; full cross-platform MIT v0.1 release BLOCKED, all80 aggregate gates
pending. Same branch/draft PR2; no merge or publication. Pulled before editing
and updated the mandatory completion contract first.

## Implemented user flow

Explicit --runtime-state/--podman-profile now supports work-changes and signed
project-work-changes in addition to the two PTY commands. The finite API accepts
no owner reader/writer: guest stdin is fixed empty. It reuses the existing healthy
finite Work lifecycle, native custody, verified exec outcome, frozen candidate
collection, seal and exact cleanup without changing those operations. Errors
return no files/status/captured output and wrap only the existing canonical
retained transaction diagnostic. No backend fallback, image pull, host source/
home/vault/socket mount, project secret injection or new recovery authority exists.

Successful captured stdout/stderr are bounded by the finite transport and returned
after exact cleanup. The adapter checks cancellation and full writes before
returning files/status to the existing owner patch flow. Short/partial/error
writes withhold that result and patch, while a displayed prefix cannot be rolled
back. An arbitrary trusted writer can block; this is not atomic/cancellable output.
Guest output may appear before final signer/snapshot/plan checks refuse export.
Finite stderr contains guest-controlled bytes, not protected owner-only receipts.
Completion/export text remains behind the unchanged authority checks and exclusive
patch creation. A final footer-write failure can occur after the patch exists.

Finite guest7 retains its verified footer/status, valid review patch and
ErrAgentExit/ANV exit1; it does not inherit PTY-only exact process-exit mapping.
Native-root Linux platform/profile/state/image/candidate checks remain, with
closed unsupported-platform stubs and unchanged Docker defaults/PTY behavior.
[User guide and concrete command shape](../../docs/FINITE_PODMAN_WORKFLOW.md)
explain fixed empty input, reviewed image prerequisites, output and retention.

## Actual acceptance added; new qualification pending

Each of the16 existing signed/legacy finite cases now also runs an independent
actual canonical CLI transaction on both native architectures. Original direct
cases and both cleanup-only recovery cases remain. The owner stdin pipe writer
stays open without data while the guest must independently observe EOF. The
fixed reviewed probe checks the existing confinement/no secret/env/host-path
conditions and produces known synthetic stdout/stderr.

Actual CLI proof requires0/1 owner status for verified guest0/7, exact status
footer/captured bytes, independent intended patch equality, original bytes/inode/
mode/mtime, fresh bound sealed/done journal and exact restored resource sets.
The same exact patch bytes are checked/applied to a separate Git tree by the
existing oracle. Raw bounded captures/hash and canonical distinct transaction
are linked to the journal binding in discovery; guest text is not sole authority.
No WaitDelay substitutes for real process/copier EOF. Source/image/profile/boot
binding remains the same as the separate direct case, with a new transaction.

Workflow job count remains49. Each finite shard now has8 serial transactions
instead of4 under the unchanged900second context. If measured timing does not fit,
split explicit independent shards; do not extend deadlines or drop original cases.
New finite CLI native normal acceptance is pending. Native finite cancellation,
unknown and post-run authority cases remain unqualified. Existing retained-refusal
paths do not complete cancellation cleanup or public/full-product admission.

## Checks and independent review

Full local race passes (cmd1.571s/guard85.553s), vet exits0, Python32 passes5.612s
before the final receipt-only delta. Final affected portable race groups pass
cmd1.167s/guard1.044s; after the two receipt-file changes, native fixture compile/
skip and final32Python pass4.920s, py_compile/diffcheck pass. No provider fixture
ran locally. One earlier focused command accidentally matched no cmd tests;
the corrected focused run and full race are the attributed results.

Portable controls cover output order, short/partial/error writes, cancellation
before/between/after writes, empty output avoiding writes, unused owner input,
invalid/pre-cancel selection, publication failure with no patch, later signer/
plan refusal after permitted guest display, and preserved finite/PTY status rules.

[Backend review](153-backend-review.md) found a receipt-integrity gap: discovery
initially ignored the finite transaction and stdout hash. Final receipts preserve
raw captures, validate bytes/hashes/known markers/footer, and bind a canonical
distinct transaction to the corresponding native journal intent. Both reviewers
reinspected the delta. The initial copied Go helper already included the concurrent
raw-capture addition; no unpreserved earlier hash is invented. [Security review](153-security-review.md)
confirms the common owner-authority flow/default Docker adapter and private
finite lifecycle/custody/transport/cleanup/recovery/TTY actor are unchanged.

Both final12-file manifests match, with no remaining confirmed finding. Backend
independent offline copied-source portable race groups pass cmd1.140s/guard1.026s;
original logs/commands/initial metadata are retained. These are portable tests,
not reviewer provider/native execution. Docs/contract/status are author scope.

## Source152 cohort and retained failure

Repaired source152 passes all six native CLI/core targets and candidate assembly,
all20 Podman PTY jobs, all6 finite/recovery jobs, both Docker workflows, publication
4/4 and the other verification checks. [Final49 jobs](153-152-final-jobs.json)
finish47success/2failure: mandatory full-product gate and ARM64 managed baseline.
This is not a successful full cohort or new153 wrapper qualification.

The paired [original baseline ZIP/API size/SHA/source/diagnostics](153-152-baseline-failure.json)
contains an unmanaged PASS and a managed FAIL. Managed old source-free forward
command124 refuses at exec-create, phase running, pending exec-create, no create
ACK and parent deadline false; exact cause remains unknown. Exact cleanup stays
false. No mutation retry, administrative substitution or unrelated pass repairs
that missing receipt. Do not mistakenly report the ZIP's first/unmanaged JSON
as the failing managed result. Earlier publication/prelude/custody failures stay
separately retained; later passes do not diagnose them.

Actual PR checkout a2933c135eb50391d8fd82962e340fe3088100df and head8e7ff2c share
full Git tree617ad018fdbc5c913800a9cf5fbf89d47587a9a1 (fetched and compared).
This is implementation-author bounded original-data inspection and job-status
evidence, not independent native replay or packaged-byte proof. No downloaded
executable ran. Source151's remaining finite jobs also finished passing; its old
core primitive failure/assembly skip and ARM64 lifecycle refusal remain retained.

## Reproduce and remaining work

Use the documented disposable rootful native prerequisites/pinned image, then
run `.github/workflows/podman-work.yml` plus all seven other workflow families.
New actual CLI cases are enforced inside legacy/signed finite shards rather than
claimed from prior direct API successes. User invocation is in the linked guide;
do not use production secrets or arbitrary host agents for acceptance.

Next obtain those actual normal results and implement finite cancel/unknown/
authority acceptance, then full qualified cancellation/recovery/public admission.
Mandatory Docker/Podman native VM/WSL2 equivalence, portable trusted-app injection,
dependency/network policies, separately limited real Codex/Claude/generic auth,
six final packages/installers/repro/docs and final review remain. Runner/account
choices stay deferred; no reliable full-product ETA exists.
