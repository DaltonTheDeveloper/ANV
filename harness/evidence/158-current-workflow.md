# 158 native recovery observations and closed refusal diagnostics

Goal ACTIVE; full cross-platform MIT v0.1 release BLOCKED/all80 aggregate gates
pending. Same branch/draft PR2; no merge/publication. Pulled before editing and
updated the mandatory contract first. This increment diagnoses the location of
refusals more precisely; it does not claim to repair the observed failures.

## Product diagnostics

Controlled-service GET refusals now distinguish resource/request/status/body-bound/
JSON/identity policy from closed transport classifications. The original10second
context,3second response-header timer,65536byte body cap, redirect policy, gate
calls and no-retry behavior remain unchanged. Lifecycle readiness still performs
both version and info reads before selecting the first refusal; schema validation
still follows two successful reads.

Finite execution now labels the original stage of a nonnil error: admission,
native session, create/inspect metadata, publication gates, attach, terminal or
postnative checks. A named-result defer wraps only the error and leaves every
partial candidate/ID/wire/status field unchanged. No success is manufactured and
no timeout, operation, journal record, ACK, result/cleanup grant or retry is added.
Labels are source constants; no provider/guest/path/URL/body/argv text is rendered.

An optional closed display label preserves the original error as Unwrap while
hiding arbitrary lower text. Direct finite errors keep exactly their original
errors.Is memberships. The journaled caller still fails once and exposes only
its previous Err class, copying only the closed lower stage. Existing multi-cause
failAt paths are unchanged. This distinction matters: early review caught the
initial use of failAt on the new outer path, which would have imported lower
unknown/context memberships. It was corrected before commit and is tested.

The new messages identify a refused stage; they do not establish why a historical
operation failed, settle an unknown mutation or permit a retry. Native current-
source regression results and any recurrence with new labels remain pending.

## Actual previous-source observations

[Final61 jobs](158-157-final-jobs.json) at4fdca57: **57success/4failure**. All18
finite jobs, six native CLI/core targets/assembly, both Docker workflows, both
baselines, four publication and ordinary verify jobs pass. PTY17/20 passes; its
three failures occur in prerequisites before the intended PTY cases. The fourth
failure is the mandatory full-product gate. No whole-cohort pass is claimed.

[Nine original ZIPs/API sizes/SHA/source/observations](158-157-native-results.json)
retain both recovery jobs, all four finite cancellation jobs and all three failed
PTY preludes. Actual checkoutbb808c27b39e93bdb8895dce3f1b6e12d3130d90 and head
4fdca57 share full Git tree1cf599ab875a5e406cee76d49188662d9e07b31f (fetched/compared).
This is bounded author inspection using unchanged157 strict report validators,
not independent native replay, packaged candidate-byte proof or current158
qualification. No downloaded executable ran.

Both native AMD64/ARM64 recovery jobs preserve old internal recovery and pass
fresh canonical CLI active-lease refusal→original close→success→spent-policy
refusal, exact resource restoration and unchanged complete done journals. Empty
channels are actual base64 strings. All four finite cancellations pass the new
CLI's exact unspent-policy refusal after observation leases close, then strict
original pending native/resource/record retention and complete post-Go namespace
checks. This verifies narrow cleanup-only recovery and pending refusal at source
4fdca57; it does not implement active/unknown cleanup or result recovery.

Three failed prelude traces remain distinct:

- AMD64 signed PTY: TestPodmanJournaledForward command0 refuses with a pending
  exec-create record after POST201 and exec-inspect GET200. No accepted-create
  publication/Work/PTY result follows. The fixture deadline was not expired.
- AMD64 signed detach: TestPodmanAuthenticatedLifecycle's first finite probe
  refuses with empty exec ID and wire status0 before verified terminal output.
- ARM64 legacy authority: the same lifecycle prerequisite refuses controlled
  operation readiness before direct container creation.

Precise timeout/identity/policy causes are unknown. No new work-recover invocation
is reached in these failed tests. Cleanup/retention/fixture service-stop behavior
is preserved in the raw artifacts; none supplies an ANV cleanup or absence proof.
In particular, do not generalize the finite retained-refusal fixture's full
service-retention guarantee to these earlier prerequisite failures.

## Checks and independent review

Focused new race groups pass1.029s; full Go race passes (cmd1.481s/guard79.818s),
vet0 and42Python/4.492s pass. Controls cover exact errors.Is parity/redaction,
unchanged zero-result preflight refusal, actual in-memory GET request/status/
body/JSON/identity/transport classification, old gate call counts and no retries.
They are synthetic local controls, not actual provider or native qualification.
Both final five-source manifests match with no remaining confirmed finding:
[backend review](158-backend-review.md) independently passes the three race groups
(1.031s) and nine AST comparisons; [security review](158-security-review.md)
independently reconstructs all four production files to exact baseline after
removing only enumerated diagnostic changes. Security did not run Go/native/
provider operations. Original controls/snapshots/logs and inert source are retained.
These parity checks are not a historical diagnosis or native repair claim.

## Reproduction and next work

```sh
go test -race ./internal/guard -run '^TestPodman(ClosedFailure|FinitePreflightStage|GETClosed)' -count=1
python3 harness/evidence/158-archive-inspection.py.txt
python3 harness/completion.py
python3 harness/completion.py --require-complete
```

On the dedicated synthetic native fixtures, rerun the exact workflow commands in
`.github/workflows/podman-work.yml` and `podman-pty.yml`; use fresh output/profile
and the same required cases. Old refused mutations are never retried/adopted by
this verification. The final completion command remains required to fail.

Continue actual failure diagnosis and usable product work: full active cancellation/
unknown-outcome recovery/public backends; Windows/macOS VM and actual WSL2
backend equivalence; portable trusted-app injection; dependency/network policy,
limited real Codex/Claude/generic acceptance; final six installers/packages,
reproducibility, documentation and final review. Runner/account choice remains
deferred by the owner. No Linux subset or reliable full-product date is substituted.
