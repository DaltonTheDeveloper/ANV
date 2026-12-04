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

## Boundary analysis

| Surface | Independent assessment |
| --- | --- |
| Parser | Narrow literal grammar; bounded scanner and total input; duplicate/expansion/quote/escape/invalid-byte refusals; errors omit input. No dotenv shell evaluation. |
| Cryptography/storage | Standard-library random-key AES-256-GCM with fresh nonce and authenticated version header; wrong-key/tamper/truncation tests. Private descriptor-root storage, create-only writes and no final symlink following; R2 fixes directory synchronization. No password KDF or keychain claim. |
| Public output | Values are not returned by CLI import/list/doctor. Public references are names-only and inert. Owners must not put values in names or selected source files. |
| Paths/snapshots | Explicit bounded text selection, hardlink/known symlink/special-file refusals, descriptor-relative root containment, retained manifest digest and baseline hashes. No auto-apply. Same-UID live host mutation and uncontrolled parents remain excluded, not solved by mode bits. |
| Docker/image | Immutable local image ID, fixed root-owned client, fixed endpoint/environment, empty private config, exact image-env policy; declared volumes/OnBuild refused, entrypoint/user/workdir overridden, healthcheck disabled. No source/home/socket mount or online option. |
| Privilege/network | Non-root, zero capabilities, NNP, read-only root, builtin seccomp and separate kernel namespaces. Positive controls demonstrate the host/env/root/network probes work before guarded denials. This is container isolation, not a hostile-kernel defense. |
| Approval | Owner public key comes from the private root outside the agent. Canonical JSON, domain-separated Ed25519 signature, sorted unique names, exact policy binding, bounded expiry. Agent-supplied alternate authorities cannot replace owner-private files from inside the guard. |
| Replay | O_EXCL owner receipt is created and synced before callback. New concurrent race test authorizes exactly one attempt; callback failure still consumes it. |
| Secret delivery | All decryption occurs on trusted owner host; selected-only map enters the reviewed image via Docker stdin. Exact environment checked before start. No plaintext env file or secret argv; stdout/stderr suppressed. Daemon administrators and trusted code necessarily see selected values. |
| Lifecycle | Live process expiry/context cleanup passes real tests; R1 adds OS-signal supervision. Cleanup is bounded and failure is reported. Uncatchable kill, supervisor suspension, power loss, daemon loss and delayed create completion remain recovery risks. |

Primary references used to confirm implementation assumptions:
[Go signal defaults and NotifyContext](https://pkg.go.dev/os/signal),
[Docker entrypoint override clears image CMD](https://docs.docker.com/engine/containers/run/),
[Go descriptor-root containment and symlink semantics](https://pkg.go.dev/os#Root).
These are supporting design references, not substitutes for the actual tests.

## Verification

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
- Final application source: 281986e7295972e5fb14badbfd5ba8766e57af3e.
  Native macOS arm64 `GOTOOLCHAIN=go1.27.4 make verify` passed after both fixes.
- Hosted run 46710211429, isolation job 142867299826, passed all real synthetic
  controls/denials plus baseline orphan-after-expiry and revised CLI shutdown
  cases. Linux and macOS core/race/vet/build and source vulnerability scan steps
  passed. PR merge checkout was 12f9b3a; final artifact provenance is evidence 014.
- `GOTOOLCHAIN=go1.27.4 go test ./internal/dotenv -fuzz=FuzzParse -fuzztime=15s -parallel=2`:
  PASS, 679,793 executions in 16.27 seconds. This is a bounded campaign.
- `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` passed before R2;
  hosted source scans passed after R2. Binary-mode scans of all four final local
  targets passed. This checks known database entries, not unknown design flaws.
- Two clean four-target builds at final source have identical SHA256SUMS,
  including source archive/toolchain metadata; every internal checksum passed.
- Native darwin/arm64 artifact passed synthetic import, retained original,
  inert references, list/doctor, wrong-key and overwrite refusals, ciphertext
  plaintext absence, owner initialization and .anv staging. macOS guard refusal
  passed. Host control could still read the retained synthetic original, as
  expected; importing does not protect an unrestricted owner-host agent.

## Reproduction

At the final application source, with Linux Docker and builtin seccomp:

```sh
GOTOOLCHAIN=go1.27.4 make verify
git fetch --no-tags origin f4542198e886093b43ce01d9cf1a335d07621648
ANV_REVIEW_BASELINE_REF=f4542198e886093b43ce01d9cf1a335d07621648 GOTOOLCHAIN=go1.27.4 make verify-isolation
GOTOOLCHAIN=go1.27.4 bash scripts/demo.sh
GOTOOLCHAIN=go1.27.4 bash scripts/build-release.sh dist/new-review-a
GOTOOLCHAIN=go1.27.4 bash scripts/build-release.sh dist/new-review-b
cmp dist/new-review-a/SHA256SUMS dist/new-review-b/SHA256SUMS
(cd dist/new-review-a && sha256sum -c SHA256SUMS)
```

CI baseline controls are intentionally permissive synthetic reproducers. Their
temporary keys and source are never real credentials, and the orphan is removed
by the test after proving the flaw. No publication or merge is part of this run.

## Scope and review conclusion

No critical/high finding was identified within the stated trusted-host,
reviewed-image, Linux/offline boundary. R1 (Medium) and R2 (Low) are remediated;
their verification and remaining crash limitations are recorded above. This is
a separate implementation review by the receiving Codex, followed by fixes and
verification by that same reviewer, not an additional independent review of
those fixes or human security certification. It cannot prove absence of flaws.

The repository's explicit immutable-image/offline v0.1 subset satisfies the
reviewed specification. It does not fulfill the broader original aspiration of
making an existing unrestricted host coding agent unable to read .env files.
No named Codex/Claude integration, interactive source-editing loop, macOS guard,
online profile, general patch operations or key recovery was demonstrated.
These remain unsupported scope, not features cleared by this review. Any launch
must describe the limited subset; production/universal protection claims fail
this review. Artifact verification in 014 passed. Review outcome: READY_EXPERIMENTAL for
the documented Linux/offline subset, with no merge/publication authorization.
