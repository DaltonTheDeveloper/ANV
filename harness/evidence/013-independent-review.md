# Independent automated review — 2026-12-01

Reviewer: receiving Codex in a separate desktop chat from the implementation
author. This is automated review, not external human certification. Requested
baseline: f4542198e886093b43ce01d9cf1a335d07621648, branch
feat/anv-v0.1-verification, existing draft PR #2. No merge or release authorized.

Read HANDOFF.md, AGENTS.md, START_HERE.md, PLANS.md, every design document,
acceptance/release instructions, all production Go files, tests, CI/harness,
author review and evidence 001–012. Also read the available original chat:
its assistant design artifacts are opaque references; user intent includes
general coding-agent credential protection. A universal host-agent protection
claim is unsupported. The specified immutable-image Linux/offline subset is
reviewable; named online agents and interactive source editing remain absent.

## R1 — Medium: ordinary CLI shutdown bypasses cleanup and signed expiry

At baseline, main has no signal handling and creates runtime contexts from
context.Background. SIGINT/SIGTERM/SIGHUP terminate the Go CLI before deferred
container cleanup. Killing its Docker attach client does not remove the daemon's
container. The selected environment and running trusted program can remain
beyond the signed expiry. Existing TestRealCancellation cancels a library
context and does not cover the executable's OS-signal behavior.

Severity is Medium within this threat model: ordinary owner shutdown is the
trigger; untrusted code is confined to a separate container with no host PID
namespace/socket. This is not evidence of a guarded-agent exfiltration exploit.
It contradicts the prior unqualified hard-expiry/cleanup claim.

Remediation: main converts SIGINT, SIGTERM and SIGHUP to context cancellation,
propagated through guard/trusted-run timeouts. Existing separate ten-second
cleanup context remains usable after cancellation. Real harness now launches
the CLI, observes a running selected-secret container, signals only its process,
requires failure, output suppression and removal, and covers non-secret guard.
An optional pinned baseline control requires an orphan running beyond signed
expiry before deleting only that synthetic fixture. CI builds the exact baseline
and runs both controls. Hosted real results at implementation commit 9963095,
run 46709597575, isolation job 142865138323: the baseline survivor persisted
beyond signed expiry; fixed SIGINT/SIGTERM/SIGHUP trusted runs and SIGTERM guard
all removed containers. Full existing isolation controls/negatives also passed.
PR checkout was merge 9a20570; the durability fix supersedes this intermediate
candidate.

SIGKILL, abrupt process/host failure and daemon disconnection cannot be repaired
by signal handling. Expiry is host-supervised, not daemon-enforced; such failures
can leave a running container and its environment. Manual owner recovery is
required. This limitation must remain prominent in the final report and guide.

## R2 — Low: initial vault creation omitted parent-directory synchronization

Import claimed a durable encrypted save but only synced the file, unlike owner
keys and approval receipts, which also sync the private directory. A crash can
lose a newly created name even after its file data is flushed. Source inspection
confirmed the missing operation; no physical power-loss experiment is claimed.
Import now reuses privateWrite, retaining create-only/no-follow mode 0600 and
syncing both file and parent directory before returning references. Originals
remain untouched. Existing real filesystem import/overwrite/link/wrong-key tests
exercise this path; power-loss recovery remains outside verified acceptance.

Also corrected stale design text saying trusted run/staging were still disabled
or incomplete, and qualified the formerly unconditional expiry claim.

## Initial verification

- Fresh checkout matched baseline and PR head; branch clean before work.
- Native macOS arm64, downloaded Go 1.27.4: baseline `make verify` passed
  race tests, vet and build using synthetic fixtures.
- GitHub run 46699795594 for baseline: all four jobs succeeded. Reviewed actual
  isolation job 142829811890 logs: real controls/denials, namespaces, selected
  keys, replay, cancellation and expiry passed. It checked out PR merge
  eab9d3343e76bef9fcf34cb384ccc118cbbf3cc4, not the head commit itself.
- Local Docker fixed endpoint and Docker Desktop status both timed out under
  bounded probes. No local Linux/container verification is claimed.
- Added a race-enabled 16-way single-approval test: exactly one runtime attempt
  may receive selected values, and a failed attempt must consume approval.

Release remains BLOCKED pending completion of this review's affected CI and
artifact rebuild. Evidence will be reconciled after actual results.
