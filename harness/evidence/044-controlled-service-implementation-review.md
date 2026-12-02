# ANV controlled-service increment: bounded implementation review

2026-12-02. Requested baseline `8966d24`; final inspected source
`dfab64135f32254a6b5e2071b6710b45c8ac64c6`.
Independent read-only production review. No product edits, commits, pushes,
external network, daemon, sudo or privileged lifecycle execution by reviewer. Only
isolated synthetic parser/path/marker tests and static harness inspection.
The early design report remains separate.

Scope: controlled-service Go/platform/test files, CLI/state/key-prefix scope,
managed discovery and lifecycle fixture/workflow, completeness coverage/optimized
checks and PODMAN_SERVICE.md/BACKENDS.md; additionally the final CI-only public
policy prerequisite helper. Production Work/Trusted/backend admission remains
Docker-only, and all 80 full-product gates remain outside this increment.

## Findings and remediation

**C11 — Medium correctness: unknown child termination could release restart authority.**
The early uncommitted supervisor bounded its post-Kill Wait, then released the
lease/creator thread even when reaping was unconfirmed. With no socket yet, a
second start could use the same store while the prior child remained unresolved.
This was a static fault-path finding, not an induced hung daemon or live overlap.

The final implementation fsyncs a random generation-bound service.active marker
before Start. Every existing marker or endpoint refuses startup. Only a matching
marker after known Wait completion is removed; unconfirmed reap, failed start or
supervisor death retains a durable restart block despite OS lease release.
Independent component tests verify unreaped retention/restart refusal, duplicate
attempt refusal, foreign-marker preservation, known-reaped clearing and unchanged
preexisting endpoint refusal. Status: addressed in final source; actual privileged
child/lifecycle execution remains separately required.

**C12 — Low: initialization and startup disagreed on aliased profile paths.**
At `dda060d`, init normalized parent links through NewPath before namespace checks,
while startup rejected the original aliased path. An isolated helper regression
confirmed normalized init acceptance with startup refusal for the same supplied
alias. This could create a profile that the reported input path could not start;
there was no isolation bypass or overwrite of existing data.

Fix `5d0776c` uses the shared serviceInputPath check before creation and startup,
requiring a short absolute canonical path and a non-aliased trusted parent.
The same helper-level consistency case now passes and the persistent alias
refusal test passes. Status: fixed; this was not a root CLI/daemon reproduction.

**C13 — Low: managed discovery labelled a client/manual config digest as server policy.**
The managed branch initially retained server_config_sha256 from the temporary
manual/client config, although the service used its private product profile.
This was evidence-label inconsistency, not observed runtime isolation failure.
At `dda060d` the argv field already recorded the actual supervisor invocation;
no claim is made that it still contained unused manual argv there.

Fix `b389d4a` records the actual profile containers.conf digest, asserts equality
with its provision manifest, and keeps the client digest separately. It also
records actual verified-child argv and separately identifies supervisor argv.
Reviewed the branch/data flow statically; no live evidence was manufactured.
Status: fixed in source; actual emitted managed report requires the native run.

**C14 — Medium correctness: valid pinned HOME contents were rejected.**
At `36b7187`, the new allowlist read two directory entries, required one regular
.rpmmacros, and also required io.EOF. An isolated actual Go directory read with
one file returned entries=1 and error=nil, so the full validation predicate
rejected its valid HOME. This was reproduced as a native directory-API behavior,
not a privileged daemon run; a service with valid configured HOME could not
reach readiness under that predicate.

Fix `dfab641` factors bounded roleContents: exact one regular .rpmmacros accepts
nil-or-EOF, while empty hooks still require EOF. Exact config hashes/private
file checks remain separate in full validation. The persistent regression and
independent exact/missing/directory/symlink/unexpected-.rpmdb entry cases pass.
Status: verified fixed on Linux file primitives; no new daemon claim.

No additional concrete implementation defect was established in this bounded
review. No critical/high finding is asserted; this is not exhaustive fault proof.

## Implementation observations

The provision is canonical/bounded/create-only and pins generation, root/lease/
roles, exact controlled files and fixed root-owned tool hashes/identities.
Root-only Linux/native guards precede setup; private parent and trusted ancestor
checks protect privileged namespace use. Profiles/partial state are not adopted
or repaired. Config/cwd/env, vfs roots, runtime/conmon, empty hooks/auto-mounts,
auth/registry files and copied seccomp are explicit. Engine temporary state uses
the private libpod-tmp role; helper PATH is only protected /usr/sbin:/usr/bin.
HOME permits only its pinned regular .rpmmacros, whose fixed safe-path setting
redirects package-query state into the private rpmdb/data role. Other HOME
entries refuse. Role diagnostics use known field names; fixture metadata is
limited to names/modes/identities under its generated roles, without contents.
Missing/changed declarations
refuse; readiness uses independent provision expectations rather than response-
derived roots/runtime/architecture.

The creator thread remains locked during the single Wait and bounded termination
sequence. Pdeathsig SIGTERM is explicitly best-effort direct-child delivery;
unknown termination is retained, not interpreted as absence. No endpoint unlink,
profile/storage deletion, automatic sudo or broad process/container cleanup was
added to product code. The lease and durable marker have distinct roles.

CLI state/key prefixes do not admit these service commands; the commands accept
no project/key/auth arguments or arbitrary program. The underlying Podman API
retains full trusted administrator authority and must never be exposed to agents.
There is no Podman runtimeClient
selection or V1 trusted-authority reinterpretation. A ready root service still
requires later verified client, capability, service-binding and recovery work.

The lifecycle fixture is explicit hosted administration: checked owned PIDs,
executable/birth checks and pidfd signalling; preexisting endpoint/config/hook/
active lease controls; normal cancellation and supervisor-death observations.
Its cleanup is confined to generated fixtures and preserves unknown starts.
These are inspected test scenarios, not reviewer-observed daemon results.

The new CI prepare helper targets only the fixed installed public seccomp policy.
It verifies the protected package-manifest namespace and fixed target-parent
ancestors, hardens only the fixed root-owned public namespace top-down by removing
group/other write
bits from no-follow, identity-checked directory FDs, verifies exact package
content/JSON, then hardens the fixed owned regular single-link policy FD to 0644
and records modes/SHA256. The workflow supplies an empty environment
except PATH. No policy bytes are replaced; product admission is unchanged. It
expressly does not claim signature/host attestation. Product code still refuses
writable dependencies. This reviewer did not execute package lookup or chmod.

## Actual commands/results

Linux x86_64, UID 1000, Go 1.27.4 linux/amd64. Exact isolated source copies matched
committed `dfab641`. GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off
GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off.
Go binary: /workspace/scratch/toolchain/go/bin/go.

```sh
go test -race -count=1 -v ./internal/guard ./cmd/anv \
  -run '^(TestPodmanService|TestReviewControlledService|TestReviewService|TestRuntimeStateCLI)'
python3 -m unittest discover -s harness -p test_completion.py -v
python3 -O harness/podman_discovery.py
python3 -O harness/podman_service_lifecycle.py
python3 -O harness/prepare_podman_ci.py
python3 harness/prepare_podman_ci.py
```

Go and all nine integrity tests exit 0. Optimized invocations explicitly refuse
before parsing/effects. The normal prepare invocation as non-root also refuses
before system-file lookup/change, as required. All final Python drivers parse. Final Go/config changes were retested at
the
updated source hashes, including the socket and HOME regressions.
The added socket-permission test created only a temporary local AF_UNIX endpoint
without an RPC connection. Fresh owned 0755 socket bootstrap is allowed only within
the existing private profile envelope, then restricted to 0600 and checked before
readiness; any preexisting socket still refuses. Actual service startup, kernel
controls, supervisor kill and root fixture actions were not executed.
Unit command construction is not runtime admission evidence.

Evidence: /workspace/scratch/anv-podman-service-final-0569qe_2/:
alias-policy-before.log, home-readdir-before.log, dfab-unit.log,
dfab-integrity.log, dfab-harness-static.log, final-source-sha256.json; prior
final-unit.log/final-completion-tests.log preserve the earlier verified snapshot.
Independent helper regressions
under repo/internal/guard/: review_podman_service_test.go,
review_service_alias_test.go and review_service_home_test.go. Earlier
static/primitive snapshots remain under
/workspace/scratch/anv-podman-service-review-hioiwx04/.

Final SHA-256 (matched committed `dfab641`):

```text
6a87d8e684e9a1c8286cf432aa603c264030f193e30e95b1ee702270e816b3b1  internal/guard/podman_service.go
839f8edfd211f4ade0c016331fbe9253dc6db7792b34589a6ba21168e7faa023  internal/guard/podman_service_linux.go
724849b99af7754b4f2909d580e5cb22144308bd752d54960ca955fa1a9cf80b  internal/guard/podman_service_other.go
a0d146ff788a4a9ddc2b67713509bab210c26707ad8001e20a2bb6012991f256  internal/guard/podman_service_test.go
f84f6cc891d8c0a26f654406ba0319d364e3fe37c15e5ddc87dde26184c8378e  cmd/anv/main.go
b1fcc50c898113f82c79c05807015c16592531fa3775155795387f6f94c631b6  cmd/anv/runtime_state_test.go
a937aa3c59b9158661d4f7d7832d58e60a8326c0c6976c3ec0985301767bd746  harness/podman_discovery.py
15068c72286ba69a773ba10347351b11925c3ce8f786d81ea063d8a926449873  harness/podman_service_lifecycle.py
4d63c4f37b394058af0ba6d762d09de306e0695857ec1e5bcefa27f68db29237  .github/workflows/backend-discovery.yml
0445ae7547d091443f429b52a04502c5d08ca198a1954638c1ec95d607b9a2a4  harness/completion.py
aed366b116e5f6bc7cf630d57cc34c320ba61b47dfe9a3cf884c065f702b0283  harness/test_completion.py
4a10ca3935f805add1e6b0d206f7958ea6b03b98322dcc46b9681db54dd7a1b0  docs/design/PODMAN_SERVICE.md
6d4fd652231722cf6d031b35e62585101fc450451114e17271e017d13785ecba  docs/design/BACKENDS.md
ad853c827414e6c9fd8293d302b95abc193c1e20062d65b920b52377bb140b59  harness/prepare_podman_ci.py
```

## Verification limits

Actual rootful Linux amd64/arm64 service/managed discovery/lifecycle evidence is
reported separately by the implementation agent and was not independently
executed or verified here. Metadata readiness and
unit tests do not establish effective kernel isolation, power-loss durability or
service/container-tree death. Rootless, desktop VM, WSL2, online agents and portable
trusted execution remain mandatory future scope. No full-product gate or release/
publication approval follows from this review.
