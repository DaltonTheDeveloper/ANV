# ANV journal/recovery increment: final bounded review

2026-12-02. Requested baseline `7c84236`. Final inspected source:
`d2938d987afbc0809c3cb7abe8b712036d7e725e`.
Independent read-only repository review. No production edits, commits, pushes,
network or daemon execution by reviewer. Only isolated synthetic files/processes
and a simulated runtimeClient were used. Early primitive report remains separate
at /workspace/scratch/anv-work-journal-review-7c84236.md.

Scope: journal/locks/tests, recovery/tests, WorkWithState, CLI state dispatch/tests,
workspace recovery driver/integration, completeness source coverage, recovery prose;
plus the final small native-core/candidate-assembly proof changes.

## Findings and remediation

**C9 — Low: optimized Python could remove essential acceptance actions.**
The original recovery driver put init, active-refusal, pause and other checks or
calls inside assert, without an optimization guard. Compilation of actual
pre-fix `1cfa4cb` source confirms optimize=1 removed the runtime-init call entirely.
This was not a demonstrated false pass of the normal fresh fixture (which could
fail later without init), but such execution could not qualify the claimed
controls. Fix `2617de6` refuses optimized Python before argv/path/process effects.
The offline -O invocation now exits1 with the specific refusal; all eight
completeness-integrity tests pass, including the added regression. Status: fixed.

**C10 — Low: paused cleanup contradicted the no-resume statement.**
The original comment/prose said recovery never resumes code, while the paused
path explicitly unpauses the orphan before force removal. The protocol model
confirms this operation. Correction `d2938d9` states the actual behavior: no new
session or patch, but existing orphan processes may briefly resume while being
removed under the retained offline isolation. No unverified stop-without-resume
behavior was introduced. Status: corrected.

No additional concrete correctness or destructive/data-retention defect was
established in this bounded review. This is not exhaustive fault/race proof.

## Implementation observations

- State init creates a distinct private directory/marker, refusing empty or
  existing paths. Canonical bounded create-only intent binds Docker/fixed socket,
  engine hash, image/token and native root/lease identities. Lease flush precedes
  intent publication; no source, argv, values, keys or auth are recorded.
- The OS lease is held through container and volume cleanup. Private no-follow,
  single-link reads, current-root checks, native lease/root bindings and strict
  record syntax refuse active, copied, replaced, public or malformed state.
- Recovery validates engine, generated name, known-ID agreement, image/label and
  present paused state. Existing volume/path/options are preflighted before any
  container destruction, then rechecked before volume removal. Failed API status
  is not treated as absence. It removes exact owned objects and retains records.
- Lost create acknowledgement can be reconciled when the exact container is
  observable and its identity is durably added. Unknown/unobservable create or
  missing volume identity remains explicitly unresolved. A done marker does not
  bypass actual absence checks. No code session or patch is recreated.
- CLI state prefix accepts only work/project-work; owner keys, guard and
  trusted-run cannot acquire this prefix. Defaults remain nonpersistent Docker;
  no Podman admission or Docker V1 trusted-authority change was found.

## Actual verification

Linux x86_64, UID1000, Go1.27.4 linux/amd64. Isolated exact source copies;
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local, GOOS=linux GOARCH=amd64 CGO_ENABLED=1
GOFLAGS='' GOENV=off GOWORK=off. Go binary: /workspace/scratch/toolchain/go/bin/go.

```sh
go test -race -count=1 -v ./internal/guard ./cmd/anv
go test -race -count=1 -v ./internal/guard -run '^TestReviewRecovery'
go test -race -count=1 -v ./internal/guard ./cmd/anv \
  -run '^(TestJournal|TestRuntime|TestReviewJournal)'
python3 -m unittest discover -s harness -p test_completion.py -v
python3 -O harness/workspace_recovery.py
bash -n harness/workspace.sh
```

Go/unit/integrity/syntax commands exited0. Optimized driver exited1 as required.
All real-daemon tests explicitly skipped in ordinary unit execution because
runtime image env was empty; those skips are not runtime evidence.

Journal tests include actual Linux separate-process contention and release after
normal exit/forced process death, create-only/retention, canonical corruption,
root/lease replacement and copied-root refusal. The CLI scope tests pass.

The independent 13-case simulated-client suite verifies volume preflight before
removal, container-before-volume ordering, durable lost-ack CID, stale-done actual
reconciliation, and no removal for wrong engine/label/image/CID/path, null paused
state, duplicate inspect keys, API errors or unresolved create. Its helper test
processes emit synthetic responses only. This models control flow and does not
prove any Docker/kernel/VM property. It ran on `2617de6` function bodies; d2938d9
changed only recovery comments/prose and native proof harnesses. Final journal/CLI
tests were rerun at the final source hashes.

Native harness inspection confirms uncached go test -count=1, five exact named
PASS requirements and packaged runtime-init/refusal checks before its new report
flag. Candidate assembly requires that flag and the successful uncached command.
Offline evaluation of the actual two assembler assertions accepts the synthetic
qualified record and refuses missing/false flag, cached command or failed test.
Native/assembly/recovery Python AST parsing passed. These checks do not execute
or attest the six-native matrix.

Evidence directory: /workspace/scratch/anv-journal-final-review-bi4_fcv_/.
unit.log, final-journal-cli.log, recovery-protocol-model.log, completion-tests.log,
optimized-before-static.log, optimized-driver-refusal.log, harness-static.log,
native-proof-gates.log, source-sha256.json; independent tests under repo/internal/guard/
review_journal_test.go and review_recovery_protocol_test.go.

Final SHA-256 (matched committed `d2938d9`):

```text
0bf4c1959ad1c80f1da6e059c06b641113de5ed15eb57ce224121c5ea87e8920  internal/guard/journal.go
7c46ff6a4eff7bc9b7f5c3c5f15c20646b5e91ccc1bae22d37e1c9ddceec496e  internal/guard/journal_lock_unix.go
1bf2862b962607f8f0d59eb7ed773d286ab81aab56e7a5bd96b84ca3f3cbcbb4  internal/guard/journal_lock_windows.go
5f7cb3720611be6676e1e1fdf40ee7ec791ab698b1868743c8116e65bb96faad  internal/guard/journal_test.go
b9bea85b275661861f65928ef16af5703543cf74b41ffc8fa1652e374d10465d  internal/guard/recovery.go
c6383f3b3ff6a0235f9dd514ff8828d6d4264d2a23dd3c043d59ab9d5fd0e7bc  internal/guard/recovery_acceptance_test.go
53ab13df9afffa1065e5f3e5e9b30a3b6d01df440144809fed2649afd3a041ae  internal/guard/work.go
6ee002b869b2f04d6b1d8677d3b7da118eb7cc010102fd80b8917752714ba8bc  cmd/anv/main.go
fbb64badf03a1511abf266fd6bcae5af127f45023bde13722142e8f613e4f51d  cmd/anv/runtime_state_test.go
75e0c4c66ee061a426d107bdd4130cdda16da1ea0778c02789615a0b75a45707  harness/workspace_recovery.py
702dc46ce7cc3a9dc6ed2efc5753b08b54af259fe829acad8328e21c40fa95ce  harness/workspace.sh
01ecdda7a24007c12f0a41769e32b67677bdaddc8cea3af6c1fa28f729958aa9  harness/completion.py
b1f2f1acf3aa281385e8dbd2b88e397fd179dae049a7a5ad20bf3b5a0bcaf987  docs/design/RECOVERY.md
a41553e101b175f70e71512d3e0580f1e7f0ffc91fa0abbabb3504fea9295008  docs/design/BACKENDS.md
f17d57fdcff73e137715169cf10b71101a45715547047bc90bdb4fa4cabaa8bd  docs/USER_GUIDE.md
bc97bc9d2d70bcd1dc35db26ff7f7094d0911d70b7a3af351b7faf587fc6df4f  harness/test_completion.py
d06117ce492cb21c3b7fde0ec563184be44b6e3547cd71b2f6526cb882052817  harness/native_core.py
20b65f58f224dfd479fae31f64ddaad72d7f88f68876c71f75589c4e425b9953  scripts/assemble-candidate.py
```

## Verification boundary

The author's local real-Docker recovery run was not independently rerun here.
Hosted full workspace/SIGKILL/paused-orphan recovery and final native Windows/macOS/
other-architecture lease/ACL/CLI execution remain separate required evidence.
File flush/lease tests do not prove power-loss durability. Corrupt/truncated or
incompletely identified crash windows intentionally retain records for exact owner
reconciliation; no prune or record reconstruction is authorized by this report.
Podman/VM/WSL2/online/portable-trusted execution and all 80 full-product completion
requirements remain outside this increment. This report grants no release or
publication approval.
