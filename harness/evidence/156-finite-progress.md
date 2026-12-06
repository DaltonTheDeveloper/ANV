# 156 finite owner authority acceptance and completed native results

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED, all80 aggregate gates
pending. Same branch/draft PR2; no merge/publication. Pulled before editing and
updated the mandatory contract first. Production Go runtime is unchanged.

## New actual acceptance path

Four finite owner authority shards cover a changed plan in legacy/signed mode,
plus a changed pinned signer in signed mode, on both native Linux architectures:
six total transactions. Every previous normal/recovery/cancellation case remains.
The900second per-shard context is unchanged. The complete CI now requires61jobs. The ordinary contract job now also runs
both finite cancellation and authority report-control suites explicitly.
New native authority results are pending.

The canonical owner CLI receives empty guest stdin while an unused owner-input
writer stays open. The reviewed guest performs real edits/tests and emits a fixed
public16384byte block. This closed mode suppresses variable go-test timing output
and emits a deterministic test-pass marker only after actual test exit0. Other
probe modes preserve their output. Owner stdout is a directly owned4096byte pipe;
the parent reads exactly the30byte fixed prefix without buffering/read-ahead.
16384 >4096+30, so synchronous owner output publication cannot finish before the
parent drains again. There is no competing stdout reader/copy goroutine.

Before allowing that drain, the test changes only its generated owner plan or
public signer. It requires private regular single-link current-owner metadata,
nofollow open and same-file identity, bounded original bytes, exact changed bytes,
fsync, same-FD readback, unchanged identity/mode and distinct before/after hashes.
Then both real pipes and the original child must join under the existing finite
context. WaitDelay/forced closure are not EOF proof. Any failed pacing/mutation/
read/context path cannot qualify. A failure-only kill targets the fixture-owned
child; it cannot produce successful acceptance.

A valid authority case requires OS exit1, exact complete deterministic guest
stdout, exact guest-stderr marker plus the generic owner refusal, no patch or
owner result footer, original source bytes/identity/mode/mtime, full normal done
journal and exact restored resource sets. Publication pacing is never cleanup
or API Running authority. Guest output can precede an owner-authority refusal;
this preserves the documented non-atomic/blocking-writer behavior. No guest
handshake, network, service restart, new mount or runtime policy is introduced.

## Local checks and independent review

Full Go race passes (guard100.794s) before the final small status-label
correction. Final focused race2.467s (including native-fixture compilation),
vet0 and39Python/7.987s pass. Same-FD hardening and the real no-mutation
positive are included in the full race. Controls cover genuine
no-mutation success, mutation ordering, wrong/short/missing prefix, failed mutation,
early child exit and a held pipe writer. Two Python methods include16 report
mutations; they validate format/pacing claims, not actual native isolation.
Final focused Python2methods/0.006s pass; optimized verifier import refuses.

Both early independent reviews require the stronger N > capacity+consumed-bytes
condition. The implementation follows it and compares the entire deterministic
output, avoiding variable timing text. Backend review also requested an explicit
finite classification flag check; discovery now requires it. Security review
caught a status-label issue: authority refusal occurs before a verified status
footer, so those negatives now record expected_guest_exit_code only and reject
a verified-status claim. Normal cases keep actual verified status/footer mapping.
No runtime guard is weakened. Both final11-source manifests match the committed
candidate files with no remaining confirmed finding: [backend review](156-backend-review.md)
and [security review](156-security-review.md). Backend independently ran seven
owned-process race subcases (2.497s), final two Python methods/16mutations (0.006s)
and nine additional format controls. Security independently ran the two Python
methods/16mutations (0.004s), with no process/native/provider execution. Original
reports/manifests/control logs and inert control source are preserved. These are
bounded implementation reviews, not final product review or native replay.

## Source154 actual results retained

[Final57 jobs](156-154-final-jobs.json): **56 component jobs pass; the mandatory
full-product gate fails**. All six native CLI/core targets and assembly, both
Docker workflows, both Podman baselines, all scoped publication/ordinary verify
jobs,20PTY jobs and14finite jobs pass. This job-status cohort does not qualify
missing full-product scope or diagnose older intermittent failures.

[Fourteen original ZIPs and bounded inspection](156-154-finite-results.json)
retain all16direct and16canonical-owner normal cases and both cleanup-only
recoveries. CLI cases cover signed/legacy,0/7 status, empty stdin, edit/create/
delete/noop, captured output hashes, independent patch application/tree checks,
complete native journals/resources and original retention.
[Four finite SIGTERM retained negatives](156-154-finite-cancel-results.json) also
pass the unchanged strict report validator, including real dual EOF, exact pending
native retention and no patch/result. They do not qualify active cleanup.

API sizes/SHA256 and archive bounds were checked. Actual PR checkout
5865fb247697e8c3224939279bca9992c0388799 and head0ee7357 share full Git tree
a3038b66862ea6579e90bc38348810c371daa4bd (fetched/compared). This is bounded
author inspection of original data, not independent native replay or packaged
candidate-byte proof. No downloaded executable ran. Earlier unknown failures
remain separate; later green jobs do not establish their causes.

## Reproduction and remaining scope

On a dedicated native rootful Linux AMD64/ARM64 synthetic runner, use the same
prerequisite and command as `.github/workflows/podman-work.yml`:

```sh
sudo -n env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 harness/prepare_podman_ci.py
python3 harness/podman_discovery.py amd64 /absolute/fresh-output --managed-service --work-flow --work-shard cli-legacy-authority
# Separately use cli-signed-authority, then repeat both on actual ARM64 with arm64.
python3 harness/evidence/156-archive-inspection.py.txt
python3 -m unittest discover -s harness -p test_finite_authority.py
go test -race ./internal/guard -run '^TestPodmanFiniteAuthorityPublication' -count=1
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

The final command must continue to fail while any mandatory gate is missing.
Current-source native authority/unknown outcomes, full active cancellation and
recovery/public admission remain unfinished. Windows/macOS VM and actual WSL2
backend equivalence, portable trusted-app injection, dependency/network policy,
limited real Codex/Claude/generic authentication/acceptance, six final installers/
packages/reproducibility/docs/review are still required. Runner/account choices
remain deferred by the owner. No Linux subset or reliable full-product ETA is
being substituted for that goal.
