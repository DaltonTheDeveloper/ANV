# 151 actual owner-terminal hangup retained refusal

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED, all80 aggregate gates
pending. Same branch and draft PR2; no merge, tag or publication. Pulled before
edits and updated the mandatory completion contract first.

## What changed and why

Added four actual signed/legacy native Linux AMD64/ARM64 hangup jobs. They close
only the fixture-owned PTY master after guest READY, raw terminal/initial geometry
and a protected acknowledgement that the original unreaped CLI child is live.
The checker ignores SIGHUP only in its isolated fixture; CLI signal subscription
is unchanged. No explicit process signal is sent for this action. Kernel terminal
hangup may deliver SIGHUP to the foreground group. No product runtime bytes change.

The driver unregisters the master before closing it, clears the descriptor and
skips all lost-terminal repair. The still-open original slave must remain the
same character device (dev/ino/rdev), and tcgetattr must fail with exactly EIO.
EBADF, ENOTTY, changed identity or a usable terminal cannot qualify. Restoration
is unavailable/false, terminal_eof=false and terminal_capture_complete=false.
The terminal hash and result/secret-output checks cover an incomplete captured
prefix only. Protected CLI/checker stderr still requires genuine EOF and joined
process success, without force. No lost Go stdout footer supplies authority.

CLI exit1 and the canonical retained transaction refusal, no patch/result, the
original native-bound pending journal, exact retained resources/identity/bytes,
and strict namespace verification after all checker defers remain required.
Fresh cleanup-only recovery must refuse that exact ineligible unspent seal;
later guest state is an observation, never a missing ACK or cleanup grant.
The private fixture/profile/service remain retained. Normal qualification, exact
cleanup, public admission, full cancellation and full product stay false even
when retained_refusal_pass passes. Arbitrary stdin EOF is not qualified.

Workflow now has20 PTY jobs; finite6 and ordinary22 plus the mandatory full-product
gate total49 jobs across eight families. Existing positive/negative jobs remain.

## Verification and review

Local Go1.27.4 full race passes (guard76.646s), vet exits0 and32 Python controls
pass5.817s before the final small oracle/expectation correction. Final affected
Go race groups pass14.112s; final32 Python controls pass4.413s. Actual local owned
PTY hangup checks raw input failure, joined unavailable terminal, protected EOF
and EIO. A separate local oracle check verifies working-terminal positive, wrong
identity refusal, actual hangup EIO and closed-descriptor refusal. py_compile
and diffcheck pass. These are local PTY/owned-child/synthetic controls, not actual
native Podman acceptance. New four hangup jobs remain pending at commit time.

[Backend review](151-backend-review.md) caught an impossible printed restoration
phase expectation: runtime deliberately excludes an untyped phase from its closed
diagnostic. Removed that assertion in Go/discovery; actual original-slave EIO and
canonicalTX refusal supply the proof. Runtime error rendering remains unchanged.
[Security review](151-security-review.md) confirms the final unavailable/prefix-only
semantics and unchanged runtime boundary. Both final reports and exact six-file
hashes are retained. Backend independent local copied PTY/pure-diagnostic
controls pass2.048s; original logs, reproducer and initial/final manifests are
retained alongside the report. No remaining confirmed finding in either scope.
These bounded reviews do not certify unsupported product scope.

## Source150 actual results, including failures

All16 Podman PTY jobs pass:8 normal cases across4 jobs,6 plan/signer refusals
across4 jobs,4 SIGTERM retained-refusal jobs and4 new Ctrl-P/Ctrl-Q retained-refusal
jobs. The8 retained negatives keep normal qualification/exact cleanup false;
original child/live ACK, no-force join, real stderr/terminal EOF, exact termios,
no patch, strict pending native retention and ineligible recovery are checked.
The4 new detach cases send no process signal and require exactly2 raw input bytes.

All six actual native CLI/core targets, candidate assembly, both Docker reviewed
workspace and both older Docker PTY jobs, both backend baselines, unit/isolation/
contract/build jobs pass. Publication3/4 passes. All6finite/recovery jobs pass:16project cases and
2actual cleanup-only recoveries. Thus45 jobs finish43success/2failure, including required full-
product failure. This is not a complete successful cohort or packaged-byte proof.

AMD64 publication-exec fails before the first intended fault: actual allocations/
original native start, phase container-start, last persisted container-start
record and last observed POST containers/create, no container receipt, no parent
deadline expiry. Its checkpoint has zero completed cases. Precise cause remains
unknown. No mutation retry, later absence, administrative cleanup or unrelated
green job supplies the missing receipt. Earlier149 ARM64legacy post-terminal-ACK
prelude refusal and148 Docker custody refusal retain their separate unknown
causes; later passes do not diagnose them.

[23 original ZIPs/API sizes/SHA256/source/observations](151-150-native-results.json)
and [45-job final snapshot](151-150-jobs-snapshot.json) preserve the evidence. Actual PR
checkout e069609b5c1ec851eaa5c67cdcb0ae6980f95a09 and head56bfd25 have exactly
the same full Git tree0c792eb6d01da9bb5b6d5b45326f701f2a5dcac0 (fetched and compared).
Implementation-author bounded ZIP inspection checks source/size/hash, captured
bytes and8 retained controls. No downloaded executable ran; no independent native
replay or final candidate byte equality is claimed.

## Reproduce and remaining work

On the existing disposable native rootful prerequisites/pinned reviewed image,
run the full `.github/workflows/podman-pty.yml` matrix. New command:
`python3 harness/podman_discovery.py ARCH OUTPUT --managed-service --work-flow
--work-shard pty-legacy-hangup` (or pty-signed-hangup). Preserve private service/
state after negatives; runner disposal is external, not ANV cleanup or durable
retention. Local controls use `go test -race ./internal/guard -run
'^TestPodman(OwnedTerminalNative|OwnedSignalControl|WorkNormalNative)$'`.

Next: inspect new hangup results, diagnose exact old
publication failures without relaxing identity/journal/joins, finish owner
unknown/foreground/restoration and qualified full cancellation/recovery/public
Podman workflow. Then complete mandatory native Docker/Podman VM and WSL2
equivalence, portable trusted-app injection, dependency/network policies,
separately limited real Codex/Claude/generic auth, six final packages/installers/
repro/docs and full-product review. Runner/account decisions stay deferred.
No reliable full-product ETA is supported.
