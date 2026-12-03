# 159: finite rejected-result cleanup; native acceptance pending

2026-12-03. Same `feat/anv-v0.1-verification` branch and draft PR #2.
Goal ACTIVE. Full cross-platform release BLOCKED; all80 aggregate gates remain
pending. No merge, publication, release tag or force push authorized/performed.
Pulled before editing and updated the mandatory completion contract first.

## Product change and boundary

Previously a genuinely terminal finite agent status outside the accepted0–124
range took the sticky refusal path and could not perform normal cleanup. The
integrated finite agent can now consume a private terminal witness for125–255,
run the full fresh post-ACK native gate, and transfer the original owner into
the existing pause/seal/exact-delete path while holding the same mutex.

The result remains refused. No captured guest output, guest status, selected
files or patch is returned. Seeds/legacy finite callers and PTY keep their old
behavior; result acceptance stays0–124. Unknown/cancel/deadline chains, mismatched
exec/candidate/wire, pending execution/resize, stale authority and incomplete
cleanup cannot grant this path. No new retry, cancellation, socket/mount, secret,
network or public/portable backend authority is added.

Cleanup uses the same normal proof budget and deletion capsule. Its seal is
created with the original owner context, because sealing revokes the provider's
linked lifetime. Background cleanup begins only after the full capsule exists;
the same25-second cleanup window and checked remove/close rules apply. The owner
gets a private cleanup-completed refusal only after capsule and API-root closure;
a later output write may fail after cleanup. It remains no-result/exit1.

An unspent seal before the first deletion can be consumed by the existing narrow
`work-recover` command. A seal attests cleanup facts, not an accepted agent result.
Active/unknown/pending/spent/begun-delete transactions still cannot be adopted.
See [finite usage](../../docs/FINITE_PODMAN_WORKFLOW.md) and
[recovery limits](../../docs/PODMAN_RECOVERY.md).

## Verification and findings

- Focused new local Go race controls pass1.039s. Final full `go test -race ./...`
  passes (guard101.768s; other packages cached); `go vet ./...` exits0.
- Python discovery:45 tests pass5.634s, including3 rejected-receipt methods and
  13 negative mutation subcases. No local privileged/native provider acceptance.
- Windows ARM64 and Darwin ARM64 guard test binaries cross-compile successfully;
  neither was executed and these are not native acceptance.
- Both independent bounded reviews cover the same19 source files. The original
  18 implementation/harness hashes remain unchanged after their final reviews.
  Reports/manifests and original controls are retained alongside this report.
- A Low receipt-consistency finding is fixed: canonical transaction and selected
  image must match the raw journal intent. Coherently rehashed wrong-image/TX
  chains are refused; runtime deletion authority was not affected.
- The first full race run failed the old structural oracle because it only
  scanned inline function bodies, which were extracted behind closed wrappers.
  The adapter preserves the OLD current/native hashes and ordered-call digest
  `b44b46fb4850b8323788daa6740230b79764232da6850c2322de87fc51d921a9`.
  Independent review then reproduced a Low adapter gap: whole-branch pruning
  hid reachable initializer/else/flag mutation code. Fixed by pinning the named
  bool parameter, exactly two top-level initializer/else-free branches and no
  other flag uses; only those exact nodes are pruned. Reviewers replayed their
  same controls against the fix. No production source contained those mutations.
  The passing final full race run includes this corrected structural guard.

Fresh native acceptance of this feature is PENDING. Four new signed/legacy
AMD64/ARM64 shards add12 independent canonical CLI transactions. Their synthetic
fixtures request125/130/255; the CLI and done journal do not expose an independent
numeric guest-status receipt. Qualification therefore covers rejected-range
cleanup/no-result behavior, not separate attestation of each configured status,
real signal delivery, PTY or active-cancellation cleanup. Existing61 jobs remain;
the applicable full cohort is now65 jobs, including the required red full gate.

## Previous source158 CI: final, with failures retained

Source `2f934a6304ec592d4763663e128305b7cbb5d316` finished61 jobs:57success/4failure.
Six native CLI/core jobs, candidate assembly, source/scans and other components
pass as job statuses; no new archive/candidate-byte proof is claimed here.
Finite17/18, Podman PTY19/20 and reviewed Docker1/2 pass. The fourth failure is
the required incomplete full-product gate. This is NOT a whole-cohort pass.

Original three failing component ZIPs, API size/SHA, bounded entries and source
metadata are retained in [failure index](159-158-failures.json). Actual PR checkout
`b932e14c85980fe834e0b9e6aa1be1c033bcc003` and source have identical FULL Git tree
`d8dffddcae4c985427f5eaf9ce3f6d0a898c5246`. Attribution is author bounded archive
inspection, not independent native replay or downloaded executable execution.

| Failed job | Observed refusal before intended case | Cause |
| --- | --- | --- |
| reviewed-workspace-arm64 | CLI backend-check-changes: current daemon custody / reviewed workspace running custody | unknown |
| podman-pty-arm64-pty-signed-hangup | source-free lifecycle: actual frozen archive guard refused | unknown |
| podman-finite-work-arm64-cli-signed-authority | source-free forward command124: provider finite terminal/native postgate | unknown |

The source158 diagnostic labels are useful observations, not a demonstrated
repair or diagnosis. Source159 cleanup is not claimed to fix these failures.
No retry/cancellation, timeout increase, fixture waiver or inferred resource
absence was used. [Final job snapshot](159-158-final-jobs.json).

## Reproduce and review efficiently

From the repository with Go1.27.4 and Python3:

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The last command MUST fail while required product evidence is missing. Actual
rootful native Linux fixtures require the dedicated disposable prerequisites and
full setup in `.github/workflows/podman-work.yml`. Use its complete setup and
`harness/podman_discovery.py --work-shard cli-legacy-rejected` or
`--work-shard cli-signed-rejected` with the workflow's other required arguments.
Do not run these root fixtures against personal projects or infer VM/WSL2 support.

Review runtime authority transfer/result suppression first, then receipt/image
binding and native failure artifacts. Keep code improvements on the same branch,
preserve original failures, and let existing CI finish instead of duplicating it.
Avoid expanding evidence-only replay when it cannot unblock product work.

Remaining product work: real active-cancellation/unknown recovery, common public
Docker/Podman and native/desktop VM/WSL2 paths, portable trusted application
injection, dependency installation and explicit network policy, separately limited
real Codex/Claude/generic authentication, full positive-negative native matrix,
final six-platform installers/packages/reproduction and final independent review.
Runner/account choices remain deferred by the owner. No reliable full-product ETA
is supported by the unfinished integrations and acceptance gates.

## Pushed source and live CI checkpoint

Implementation source is `a2e0ef826060abce960e9e04c4add856170a3e0c`, pushed to
the existing branch and PR #2. [Partial65-job snapshot](159-ci-in-progress.json)
is NOT a final cohort result or feature qualification. The required full-product
gate fails as expected; remaining native workflows must finish. Follow these runs:

- [finite work/new rejected-result cases](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47108986075)
- [Podman PTY](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47108986132)
- [six native core targets/assembly](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47108986180)
- [verify/full gate](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47108986059)

Security review's nested oracle controls and the first failing full-race log are
also retained in the [artifact index](159-review-artifacts.json). The follow-up
commit is documentation/evidence only and uses `[skip ci]` to avoid duplicating
the running source-matched cohort. No implementation, security or build file
changes or gate waivers accompany it. Read results against their exact source,
not the follow-up documentation commit. Leave current native acceptance pending.
