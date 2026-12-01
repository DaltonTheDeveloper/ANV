# Resumed product increment — workspace acceptance in progress

Current product increment classification: BLOCKED pending real supported-path
workspace acceptance and source-matched artifact refresh. The prior independent
review is complete; the old reviewer-assignment blocker is not reopened.

`anv work` is being added for reviewed files in private disposable /work memory,
streamed program input/output and safe patch capture. Root remains read-only;
no owner repository/home/secret/socket mount or inherited project env is added.
Trusted-run keeps its separate immutable-image/selected-key boundary.

Local unit/race/vet/build checks pass. Local rootless Docker's actual freezer
probe fails with cgroup.freeze missing, so workspace preflight refuses before
editing. Hosted Linux must supply real acceptance; no mock or weakened fallback
is counted. See docs/design/WORKSPACE.md and upcoming workspace evidence.

Existing review/artifact provenance below remains historical and accurately
scoped. It does not assert that the new product increment is independently reviewed.
No merge or publication is authorized.

## Historical completed baseline review report

# ANV v0.1 independent review and final candidate report

Classification: **READY_EXPERIMENTAL for the documented Linux/offline subset**.
Independent automated implementation review is complete. No critical/high finding
was identified within that boundary. One Medium and one Low finding were fixed.
This is a reviewable experimental candidate for synthetic evaluation, not a
production-security certification or completion of the broader host-agent goal.

Existing draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2) and branch
`feat/anv-v0.1-verification` are preserved. No merge, tag, release, package or
external announcement was published. Publication/merge authorization is absent.

## Review identity, scope and findings

The receiving Codex reviewed baseline
`f4542198e886093b43ce01d9cf1a335d07621648` in a separate chat from the original
implementation author. It read the handoff, working agreement, specification,
threat model, all production code, tests, harness, CI and historical evidence.
This was automated review; the same receiving reviewer implemented and verified
the fixes. No additional independent review of those fixes or human certification
is claimed. Detailed analysis and reproducible commands are in
[review evidence 013](../../harness/evidence/013-independent-review.md).

| Finding | Baseline behavior | Remediation and evidence |
| --- | --- | --- |
| R1 — Medium: CLI shutdown bypassed container cleanup | SIGTERM killed the executable while its synthetic selected-secret container continued beyond signed expiry; prior cancellation test exercised only a library context | Commit 9963095 handles SIGINT/SIGTERM/SIGHUP through the execution context. Real baseline failure and revised CLI cleanup/output suppression passed on hosted Linux |
| R2 — Low: vault name not directory-synced | Import flushed ciphertext but omitted parent-directory synchronization despite its durable-save claim | Commit 281986e reuses the existing create-only file-and-directory sync helper; native and hosted import/overwrite/link checks pass. No physical power-loss test is claimed |

Stale design claims that staging/trusted run were incomplete were corrected.
The former unconditional expiry claim now describes its live-supervisor limit.
There are no unresolved critical/high findings identified by this review.

## Actual supported boundary

Strict literal dotenv import retains originals and writes a random-key AES-GCM
private vault. Public references are inert names; list/doctor emit names/status.
Explicit existing-text selections become hash-bound snapshots; export produces
manual-review patches. It does not discover secrets in arbitrary selected text.

The untrusted program must run inside the Linux offline guard. Immutable reviewed
images run with fixed argv, non-root UID, dropped capabilities, NNP, builtin
seccomp, read-only root, private namespaces, no inherited project environment,
no host/source/home/socket mounts and network none. Owner approval outside the
agent binds image, argv, selected names, manifest, network, expiry and nonce.
Selected values enter the reviewed trusted image through Docker-client stdin;
program output is discarded and approval is consumed once before execution.

The owner's host, signing/public-key authority, encryption-key stream, Docker
daemon and reviewed trusted image remain trusted. An unrestricted host Codex or
Claude session can still read retained .env files. Installing/importing ANV does
not block it. The original broader aspiration is therefore not completed by this
candidate. The repository's explicit immutable-image/offline subset is satisfied;
only that subset receives READY_EXPERIMENTAL classification.

## New verification

Final application/artifact source: `281986e7295972e5fb14badbfd5ba8766e57af3e`.
All test data and authorities were synthetic.

- Native macOS arm64, Go 1.27.4: race tests, vet, build and synthetic demo passed.
  A 16-way approval race permits exactly one attempt; failed execution consumes it.
- [Hosted run 46710211429](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46710211429)
  passed Linux/macOS core and pinned source scans, real Linux isolation and artifacts.
  Isolation job 142867299826 contains actual positive controls, guarded negatives,
  kernel namespace comparisons, selected-only values, output suppression, replay,
  manifest/signature refusals, cancellation and expiry. The baseline orphan survived
  expiry; revised SIGINT/SIGTERM/SIGHUP trusted runs and SIGTERM guard cleaned up.
- Native parser fuzzing: 679,793 executions in 16.27 seconds, passed; not exhaustive.
- Pinned govulncheck v1.10.0 source checks and binary checks of all four final local
  targets passed. These cover known database entries, not unknown flaws.
- Native darwin/arm64 candidate smoke passed import, original retention, inert
  references, list/doctor, wrong-key/overwrite refusal, ciphertext checks, owner
  initialization and public .anv staging. macOS guard correctly refused execution.

Local Docker's fixed endpoint and Desktop status timed out. This review's real
container evidence is hosted Linux; historical rootless tests remain historical.
The new Linux candidate binary, Linux arm64 and Darwin amd64 were cross-built,
not natively executed in this review. Hosted Linux runs the source-built CLI.

## Rebuilt artifacts and provenance

Two clean local four-target builds at 281986e produced identical binaries,
source archive and metadata; all internal checksums passed. Downloaded CI artifact
15521930766 matched its service ZIP SHA256
`411e8ad016bdc87b9c0df35b403aef1fecf923a0477bc616d0f23a0620c082bd`.
Its internal checksums verified and every binary matched the local candidate byte
for byte. CI source was PR merge commit
`12f9b3ad86f4fa0c5c725e92f09ef308dfcecbd3`; production/test application paths match
281986e exactly. Source archives and compiler-host metadata differ as expected.
Later report/state commits do not change application code.

See [provenance 014](../../harness/evidence/014-reviewed-candidate.json) and
[local checksums](../../harness/evidence/014-reviewed-artifacts.sha256).
Evidence 008–012 and intermediate 9963095 binaries are superseded candidates.

## Residual limitations

Expiry and cleanup require a responsive ANV supervisor and daemon. SIGKILL,
supervisor suspension/crash, host failure, disconnected daemon or a delayed
create response may leave a running program and selected environment beyond
expiry. Docker has no independent expiry watchdog. Ordinary shutdown signals
now request bounded cleanup; owner recovery targets a verified individual
transaction as documented in [owner protocol](../design/OWNER.md).

Untrusted kernels/daemons, same-UID hostile host processes and unrestricted host
agents are outside the boundary. Trusted images and daemon administrators see
selected values. Output suppression does not eliminate exit-status/timing side
channels; Go does not guarantee complete secret-memory erasure. Image manifest
labels are an owner-reviewed association, not build-provenance attestation.

Named online Codex/Claude profiles, macOS guard, interactive source editing,
added/deleted/binary patch operations, key rotation/recovery, every native
architecture and exhaustive crash/power-loss recovery remain unsupported or
unverified. Homebrew remains an unfilled template and launch copy a draft.
READY_EXPERIMENTAL clears the documented review/verification gate only; it grants
no merge/publication authorization and supports no universal protection claim.
