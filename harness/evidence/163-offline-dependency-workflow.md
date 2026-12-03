# 163: offline dependency workflow and Windows checksum transport fix

2026-12-03. Same branch `feat/anv-v0.1-verification`, draft PR #2. Pulled before
editing, read HANDOFF/FINAL_REPORT/RELEASE_GATE/AGENTS and updated the mandatory
full-platform contract first. Goal ACTIVE; full cross-platform release BLOCKED,
all80 aggregate gates pending. No merge, publication, tag, force push or new
runner/account decision. No production Go/runtime/secret-boundary changes.

## Product work

Added a runnable [local npm dependency example](../../examples/dependencies/README.md).
The owner stages explicit public text and a local package. Inside the existing
private disposable workspace, npm installs an ordinary local package copy
offline, a Node subprocess imports and uses it, and the task creates a reviewable
edit/create/delete result. Only separately reviewed text candidates export; the
host original tree, HOME, package cache, secrets and sockets are not mounted.
Image preparation is explicit owner setup; runtime uses its immutable image ID.

The final image copies the public Node filesystem into `scratch` with only the
canonical PATH metadata. Direct Node-image inherited environment keys remain
correctly refused by the unchanged guard. Actual Node/npm/image versions and
hashes must be recorded by native acceptance; a public tag is not authorization.

The task uses explicit offline/no-audit/no-fund/no-save/no-lock/install-links
settings, empty private npm configs and a private HOME/cache. Same-npm root and
dependency lifecycle-hook positives run in separate guest scratch; their absence
is checked during the ignored-script install. Imported dependency code remains
arbitrary guest code. Ignore-scripts is an installer option, not containment.
A fresh-cache synthetic registry request must produce ENOTCACHED; the task then
reports that expected refusal and exits0 with an empty patch after normal cleanup.
This is not a guard-failure/cancellation-cleanup test.

Two new native Docker AMD64/ARM64 jobs run unchanged source-free native controls
and capability checks, then four signed/legacy install/cache-miss sessions each.
Same-image Node and identical JavaScript canary bytes reach a synthetic owner
server in an explicit network-enabled fixture control. Inside ANV's unchanged
network-none workspace, connection must refuse and no canary bytes may arrive.
Reachability is checked again after every session. No project/auth values enter
that connection. Exact manual patch trees, original bytes/identity/mode/mtime,
dual EOF and resource sets are checked. All69 previous jobs remain (71 total),
with existing bounds preserved; new jobs have30-minute limits.

New actual native image/workflow qualification remains PENDING. This increment
does not admit Podman, VM/WSL2, online packages/authentication, binary dependency
transport, larger resource budgets or any missing full-product gate. It provides
a narrow usable offline source-package workflow while those remain required.

## Review and local validation

Early and final bounded independent reviews cover the new workflow and checksum
checker. Findings fixed before commit: exact owned-child cleanup was skipped
after stream-close/selector-setup faults; a final EOF/wait deadline grace could
admit late completion; and fixture enumeration read unknown/symlink-followed
bytes before checking its closed public inventory. Cleanup attempts are now
independent, setup is protected, final deadlines are strict and all fixture
metadata/inventory is validated before any byte read. A misplaced no-output unit
assertion was also restored to the rejection branches.

Local controls exercise actual owned processes, complete EOF/output limits,
timeouts with still-live children, injected close/setup faults, unknown dotenv/
symlink/hardlink refusal before reads, and report write/sync/close failures that
cannot retain a qualifying success. Native/provider/binary execution is not
inferred from these controls. A separate host Node24/npm11 tooling smoke proves
the local ordinary-package install/use, root/dependency hook positives and
suppression, and offline ENOTCACHED protocol. It is not ANV admission or the
actual Node22 image test. Full local Python suite65 tests/8.738s PASS; final
dependency controls6/.227s and inspection controls8/4.110s PASS. Syntax/diff checks
pass; no Go/runtime sources changed or new Go test execution is claimed here.
Exact review hashes/logs are archived; fresh hosted acceptance remains pending.

A local owner image-build attempt fails before acquiring the public Node base:
the Docker Hub anonymous-token endpoint connection is refused by this execution
environment. No image/container/package execution or ANV acceptance followed.
The build log is retained; no credential request, guard change or retry masks it.
Hosted native workflow acceptance remains the next actual test. The local daemon
also declares rootless operation, outside the unchanged reviewed-change guard's
native-rootful admission scope.

[Backend review](163-backend-review.md), [security review](163-security-review.md),
[original controls/hash index](163-review-artifacts.json).

## Actual source162 artifact inspection and Windows failure

At source `e0203e4b1843032e4571cadefff639240b726566`, four original Linux/macOS
supplementary report/binary ZIPs and all four canonical source-part ZIPs were
downloaded and checked against official API size/SHA metadata. The actual
checkout `47590d7d648be15ac368b60ebdebf57cbd7f663a` has the same full Git tree.
All four bounded bundle checks pass. The complete52,892,910-byte Linux/amd64
compressed source reconstructs, matches its authenticated description and
verifies every Git blob/mode against the exact commit. All four raw-TAR
declarations agree. This reads actual candidate bytes; it does not execute them
or independently replay the producer's absent CLI/A/B binary copies.

Both actual Windows native CLI/core steps and original full uploads PASS, but
supplementary preparation FAILS at checksum membership/equality. Candidate
assembly is consequently SKIPPED, not passed. Both decoded job logs are retained.
The unchanged producer uses Python Path.write_text; native Windows emits CRLF,
whereas the new supplementary checker expected LF only. A source-backed fixture
reproduces the mismatch; original oversized Windows bundles were not read here.

Fixed the checker to accept the exact complete LF table or, only for Windows,
the exact complete CRLF table. A/B original table bytes must still be identical;
all hashes, membership, ordering and retained original bytes remain required.
No generic whitespace normalization, mixed/bare-CR/extra-line acceptance or Unix
CRLF allowance. Eighteen target/ending controls plus six-target fixture tests
cover the change. Actual refreshed Windows acceptance remains mandatory/PENDING.
Primary source/archive production and full assembler checks remain unchanged.

[Artifact/API/result index](163-162-native-results.json), [native step snapshot](163-162-native-jobs.json).
Exact selected reports/index/metadata are retained in a derived ZIP. Original
eight downloaded ZIPs stay local and are referenced by official artifact ID,
digest and size; complete Git source chunks are not recursively recommitted into
their own source tree. Redownload is subject to GitHub artifact retention. The
Windows logs are exact API-decoded UTF-8 text, not a raw job-log archive claim.
The [final69-job snapshot](163-162-final-jobs.json), completed at15:43:35UTC,
is64success/4failure/1skipped. Failures are the two Windows supplementary steps,
the source-free lifecycle case below, and the required full-product gate.
Candidate assembly is skipped. This is not a whole-cohort pass.

One current AMD signed-detach shard fails its source-free authenticated lifecycle
prelude before any intended PTY work: the fixture reports finite exec final native
session refusal, API terminal/code1 text,25.84s. Its original ZIP/API size/SHA and
actual-checkout binding are retained in [failure index](163-162-failure.json).
Cause remains unknown; the fixture's numeric text is not independent guest-status
attestation, cleanup/absence or a causal repair claim. Earlier source161's four
component failures remain historical failures even when a current job passes.

## Remaining product work

Refresh Windows supplements/full assembly and inspect all six current native
results. Continue dependency/network policies and separate limited real agents,
common Docker/Podman/VM/WSL2 capability/admission/recovery, full cancellation and
unknown recovery, portable trusted-app injection and migration rebind/faults,
the complete actual native attack matrix, final six packages/reproduction and
final independent review. Prior unexplained prerequisite failures remain recorded;
a later successful component does not diagnose their cause. Runner/account
choices remain deferred by the owner. No reliable full-product ETA yet.

```sh
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/completion.py
python3 harness/completion.py --require-complete
git diff --check
```

The required-complete check must fail while mandatory full-product evidence is
missing. No Linux component or missing Windows artifact can waive that contract.
