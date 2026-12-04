# 161: terminal rejected-result cleanup; native acceptance pending

2026-12-03. Same branch `feat/anv-v0.1-verification`, draft PR #2. Pulled
before edits, read the handoff/report/gate and updated the completion contract
first. Goal ACTIVE; full cross-platform release BLOCKED/all80 aggregate gates
pending. No merge, publication, tag, force push or runner/account choice.

## Product change and preserved boundary

The integrated Podman PTY agent can now hand a genuinely terminal rejected
125–255 result into the existing exact normal cleanup path. Result admission
stays0–124. The private terminal method has only one caller, the integrated Work
path, and already requires a Work journal. Its separate third return value owns
the cleanup capsule; an error still clears every result field.

All original input/output/control/watch actors join, terminal restoration succeeds,
and exact API terminal inspection, terminal ACK and fresh post-ACK native checks
finish before the new branch. A private TTY witness binds original exec/candidate
ID, terminal/range and101 raw-stream wire; finite/multiplexed witnesses cannot
substitute. Unknown/cancel/deadline identities and buffered output refuse.

The same mutex stays held through the existing normal pause/seal handoff. The
original owner context is saved before linking the actor lifetime, because sealing
revokes that lifetime. The TTY execution block stays true: no replacement command
or lifecycle flag reset is granted. Existing capsule/native/journal/closure proofs,
25-second cleanup context and operation/resize budgets remain unchanged.

Work owns and closes the returned capsule before generic error handling. No
candidate collection, guest status, files or review patch is returned. The exact
cleanup-completed refusal reaches the owner only if the capsule, API-root and
outer sticky terminal-finish checks all succeed. A later owner output failure can
still occur after cleanup. Live untrusted terminal bytes were already displayed
and cannot be recalled; this path does not claim empty/captured/suppressed output.

Active, unknown, detach, hangup and pre-seal cancellation keep their old refusal/
retention behavior. A complete known-terminal seal remains a narrow cleanup-only
fact, not accepted result/status or an active recovery grant. Finite behavior and
the default Docker path are preserved. VM/WSL2/other-platform/online/public backend
qualification is not introduced.

## Checks and independent review

Local full race passes (cmd1.653s, guard96.611s; other packages cached), vet exits0.
All48 Python tests pass7.556s. The three new receipt methods include14 mutations
and five no-footer checks. Private witness controls cover125/130/255 and3×17 TTY
cross-mode, context, ID, wire, range and buffered-field refusals. Existing finite
and checked-capsule controls remain required.

Both final16-source bounded reviews find no remaining confirmed finding. Source
normalization reconstructs the old TTY file after only the enumerated return-slot,
saved context and final high branch changes; original normal gates/order/errors
remain. Independent mutations detect removed/reordered gates and flag changes.
Receipt controls also use coherently relinked negative chains. Common capsule,
API/outer-terminal closure and nine related provider/model/recovery/default-CLI
files remain unchanged. A final help-only addendum fixes the old blanket nonzero
finite-status claim and documents the new refused range/live-output limit.

[Backend/core review](161-backend-review.md), [security review](161-security-review.md),
[original controls and hash index](161-review-artifacts.json).

Four new signed/legacy AMD64/ARM64 PTY shards add12 independent owner cases, keeping
all65 prior jobs (69 total). They request125/130/255 only after real input/resize/
interrupt/subprocess/edit/test completion. Each requires checked restoration,
terminal and protected-stderr EOF, exact owner1/TX-bound cleanup refusal, no patch
or owner status footer, strict original done journal, bounded resize pairs and
original/resource preservation. The aggregate900-second and45-minute job bounds
are unchanged. Native execution/timing of these NEW cases remains PENDING.
Configured numeric guest codes are fixture inputs, not independent numeric
guest-status receipts, and are not actual process-signal termination tests.

## Previous source160 CI and inspection limits

Source `ae9f4538b55e802559a7bc8ecc251cbdf6de5592` finishes65 jobs:60success/5failure.
Six native CLI/core jobs and candidate assembly pass. Seven decoded job logs are
retained with exact UTF-8 hashes and source-matched migration markers/success
lines. Actual PR checkout `c4f2dc2b1895a9bc1ffb3c53f68ba35e82447827` and source have
the same FULL Git tree `6ef87580d9a6a8aabe97fc3613ef52551787a6d0`.

This is job-log inspection, not native report/archive/binary inspection or
independent native replay. Advertised native bundles are109–111MB; the assembly
bundle is69MB. They exceed the32MiB file reader limit and were not downloaded.
Artifact IDs/digests/sizes and log archive are indexed for later inspection; no
new packaged-byte or reproducibility proof is claimed from those unread bundles.
For faster review, upload small receipt artifacts separately in a future source
increment while preserving the full packages and all verification requirements.

Four original failing component ZIPs pass API size/SHA, bounded-entry and source
checks and are retained alongside the logs in [native/failure index](161-160-native-and-failures.json).
[Final job snapshot](161-160-final-jobs.json). Exact observed failures:

| Component | Observation | Limit |
| --- | --- | --- |
| ARM finite legacy rejected | controlled service readiness unavailable | before Work |
| ARM finite signed authority | `finite canonical CLI result 0 EOF`,267.99s | fixture text;0 is not independent owner/guest status proof |
| AMD PTY signed cancellation | driver initial-control; joined attach IO / initial resize refusal | intended control not qualified |
| ARM PTY signed normal | driver finish; generic owner retained refusal | normal case not qualified |

The fifth failure is the required incomplete full-product gate. Causes of the
four component failures remain unknown. No retry, timeout increase, inferred
absence/cleanup, whole-cohort pass or causal repair claim is made. New terminal
cleanup only applies after the full proven terminal boundary and cannot authorize
cleanup at these earlier/unproven failures.

## Runnable verification and remaining work

```sh
go test -race ./...
go vet ./...
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The last command must fail while required full-product evidence is missing. On
dedicated disposable native rootful Linux runners, use the entire setup in
`.github/workflows/podman-pty.yml` with `pty-legacy-rejected` or
`pty-signed-rejected`. No cross-build/mock/generic Linux run replaces native
platform, WSL2, VM or real limited-account acceptance.

Remaining: full active-cancellation/unknown recovery, common public Docker/Podman
and VM/WSL2 support, migration rebind/exhaustive faults, portable trusted app
injection, dependency installation/network policies, separately limited real
Codex/Claude/generic auth, complete native attack matrix, final six-platform
packages/reproduction and final independent review. Runner/account choices stay
deferred by the owner. A Linux component cannot complete this goal; no reliable
full-product ETA is supported by the unfinished integrations and acceptance.
