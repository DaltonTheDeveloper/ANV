# 157 explicit owner cleanup-only recovery

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED/all80 aggregate gates
pending. Same branch/draft PR2; no merge/publication. Pulled before editing and
updated the mandatory contract first. This increment adds a usable owner CLI
entry point to the existing narrow recovery path; it does not broaden authority.

## Product change

`anv --runtime-state STATE --podman-profile PROFILE work-recover IMAGE TX`
requires explicit selectors and the existing native-root Linux/WSL refusal fence.
It bypasses key/vault/input parsing and has no input reader. The exported guarded
adapter validates image/transaction and calls the unchanged private recovery.
Non-Linux refuses, and default Docker behavior is unchanged.

Eligibility remains a complete unspent normal-work seal with no pending execution,
resize, candidate, closing/done state or prior container-remove-begin. The same
API/boot/profile/image binding, exclusive journal lease, original paused CID,
fresh native locator/parent, data-handle closure, exact retirement and removal
rules remain. Private seal/recovery/remove/model/store/provider/transport/API
logic is unchanged; no new grant, retry or active/unknown-work adoption exists.

The CLI uses a two-minute context and prints its cleanup-only receipt only after
recovery returns through checked native/journal/API closures. Recovery errors or
post-call cancellation withhold that receipt. Output error/short write returns
an error and may leave a prefix after cleanup already completed; no atomic-output,
rollback or safe-retry promise is made. A spent transaction remains ineligible.
No files, patch, guest output or verified guest status can be recovered.
[Owner usage and limits](../../docs/PODMAN_RECOVERY.md).

## Native acceptance implemented; current execution pending

Both existing actual internal fresh-child recovery cases remain. Each recovery
job additionally creates a fresh source-free canonical owner CLI case: joined
active-lease refusal while the original capsule stays live, original closure,
real CLI success, full done-journal/resource restoration, then spent replay with
an exact unspent-seal policy refusal and unchanged records/resources. The done
observation lease closes before replay, preventing a lease-contention false proof.
Unused owner stdin remains held open; no WaitDelay or forced EOF can qualify.
Two transactions per recovery job retain the existing900second context; actual
new timing is pending. Job count remains61.

All four finite cancellation cases additionally invoke the new CLI only after the
old strict retention observer has returned and closed every lease/native handle.
They require the exact unspent-seal policy refusal, then repeat strict original
pending native/resource/record checks. Post-Go complete namespace retention and
fixture/service teardown refusal remain mandatory. This is retained refusal,
not active cleanup. Native canonical CLI recovery/pending-policy acceptance is
pending; local fixture compilation/skips cannot qualify it.

## Verification and review

Local full Go race passes (cmd1.694s, guard83.213s) before the final report-only
chain/empty-channel fixes. Vet0 and42Python/4.641s pass. Final focused race (cmd1.041s/guard1.026s) and vet0 pass. Both final16-source
independent review manifests match with no remaining confirmed finding.
[Backend review](157-backend-review.md) independently passes selected race groups
(cmd1.029s/guard1.037s), eight Python methods (0.045s) and six receipt controls.
[Security review](157-security-review.md) independently passes three Python
methods/17mutations (0.007s); no process/native/provider execution by that reviewer.
Original reports/manifests/before-after controls/logs and inert sources are retained. New receipt tests cover
success/refusal, mismatched identity/status/output, chain/prefix and spent-policy
mutations; these are synthetic format checks, not native proof.

Early independent reviews preserve unchanged grant/closure semantics, require
active/pending lease ordering and distinguish runtime failure from post-cleanup
output failure. Security review found Low F1: decoded prefix equality accepted
re-encoded raw bytes, a copied broken hash link and sequence=True. Fixed checks
compare raw prefixes and bound/type domain, sequence, native ID, previous-file/
raw-SHA links and duplicate JSON keys. The actual Go filesystem/semantic loader
remains the authority; Python checks report relationships only. Three unit
methods/17mutation subcases pass; independent before/after controls are retained.

A separate author check caught empty capture channels encoded as JSON null from
nil byte slices. The producer now uses nonnil empty slices (empty base64 string).
A bounded synthetic two-process-case encoding control exercises the actual Go
producer serialization; it is explicitly not real CLI/native cleanup evidence.
New native acceptance remains pending after these changes.

## Previous source156 observations

All four native finite owner authority jobs pass, six actual plan/signer cases
on both architectures. [Four original ZIPs/API size/SHA/source/observations](157-156-authority-results.json)
retain exact deterministic output/pacing/mutation hashes, owner1/refusal/no patch,
normal done records, original retention and resource restoration. Guest status
is expected only, with no invented verified-status field.

Actual PR checkout3786d579be8c54a450ca2a6b683db0bc00994315 and head d1367c0 share
full Git tree db0d3e906afd25c1491d21f8d3871f2b51f2d117 (fetched/compared). The
reviewed156 validator is unchanged. Inspection is author bounded original data
verification, not independent native replay, packaged candidate-byte proof or
new157recovery qualification. No downloaded executable ran. [Final61job cohort](157-156-final-jobs.json) finishes60component successes and
one failed required full-product gate. All six native CLI/core targets/assembly,
Docker workflows/baselines/publication,20PTY and18finite jobs pass. Job status
alone is not independent artifact/native/packaged-byte proof for all those scopes;
no full-product pass or older unknown-failure diagnosis is claimed.

## Reproduction and unfinished goal

```sh
go test -race ./cmd/anv ./internal/guard -run '^TestPodman(RecoveryCommand|CleanupOwner)' -count=1
python3 -m unittest discover -s harness -p test_podman_cleanup_receipt.py
python3 -m unittest discover -s harness -p test_podman_work_finite_cancel.py
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

On a dedicated synthetic native rootful Linux runner, prepare the prerequisite
as `.github/workflows/podman-work.yml`, then run:

```sh
python3 harness/podman_discovery.py amd64 /absolute/fresh-output --managed-service --work-flow --work-shard recovery
# Repeat on actual ARM64 using arm64, plus finite-legacy-cancel/finite-signed-cancel.
```

The required completion command must still fail. Full active cancellation/
unknown-outcome recovery/public backend use, Windows/macOS VM and actual WSL2
backend equivalence, portable trusted-app injection, dependency/network policy,
limited real Codex/Claude/generic authentication/acceptance and final six-platform
installers/packages/reproducibility/docs/review remain required and unfinished.
Runner/account selection remains deferred by the owner. No Linux subset or
full-product completion date is substituted for the goal.
