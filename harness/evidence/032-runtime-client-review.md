# ANV retained runtime-client correctness review

2026-12-01. Baseline `40dbb9dc079e800565ca53bff38c1e48773798a0`, plus the
working-tree files hashed below. Independent read-only production review;
all reviewer code/tests and this report are in scratch. No production edits,
commits or pushes. Synthetic local fixtures only, no real credentials.

## Finding and resolution

**C6 — Low: real refusal test was not selected by the acceptance driver.**
Initially TestRealDockerInspectionAndOwnershipRefusals required ANV_TEST_IMAGE,
so normal unit runs skipped it, while isolation.sh selected only the existing
cancellation/expiry tests. A successful hosted run would therefore not execute
the new typed-field and ownership negative controls. The implementation agent
fixed the real-image invocation to select anchored cancellation OR the new
inspection/ownership test, with a marker printed only after success. Reviewed
the corrected script and ran bash -n on both modified harness scripts. Status:
fixed in the recorded working tree; actual hosted execution remains pending.

No additional concrete correctness or signature-boundary regression was found
within this bounded review. This is not exhaustive concurrency/fault proof.

## Reviewed behavior

- Run and Work each construct one Docker client and retain it through their
  operation and independent bounded cleanup contexts. Its fixed executable
  path/config/socket/client environment are reused; config cleanup runs after
  resource cleanup. Production calls no longer reconstruct clients via the
  historical test-only command helper.
- Only dockerClient is admitted. V1 trusted execution constructs Docker itself
  and has an explicit backend-name check for a secret-bearing call. No new
  backend/config selector was added to V1 authority or to the agent workspace.
- Cleanup inspects the generated transaction name, matches label and a valid
  immutable ID, and checks the returned create ID when known. A valid known
  mismatch refuses removal. Interrupted/invalid create output leaves expectedID
  empty for label-checked name recovery; subsequent removal uses the inspected
  immutable ID. Workspace unpause/removal also uses that ID. Container cleanup
  precedes label/options-checked volume cleanup. This recovery branch was
  inspected, not exercised with an actual truncated create transport in this
  review.
- Docker inspect now requires typed, present Memory/NanoCpus/PidsLimit and
  Privileged/PublishAllPorts/PidMode/UTSMode values, alongside existing restrictions.
  The required exact resource values match create flags. This validates reported
  configuration, not independent kernel enforcement or Podman schema equivalence.
- backend-check takes only an immutable image argument and invokes the existing
  offline workspace using generated public text, fixed argv and no caller input,
  key, vault, snapshot or source directory. Its success message names Linux Docker
  offline scope. It is not a full isolation/online/backend certification command.

## Actual verification

Isolated exact-baseline checkout overlaid with recorded files. Linux x86_64,
UID1000, Go1.27.4 linux/amd64. Environment GOOS=linux GOARCH=amd64 CGO_ENABLED=1
GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local. Go binary actually used:
`/workspace/scratch/toolchain/go/bin/go`.

```sh
go test -race -count=1 -v ./internal/guard ./internal/approval ./cmd/anv
ANV_TEST_IMAGE=SYNTHETIC_IMAGE_ID go test -race -count=1 -v ./internal/guard \
  -run '^TestRealDockerInspectionAndOwnershipRefusals$'
bash -n harness/isolation.sh harness/workspace.sh
```

All exited0. Independent parser cases reject missing, null, wrong-type and unsafe
values for all seven newly required fields; a synthetic valid schema passes.
Independent command-construction cases verify ambient Docker/project selections
are not forwarded, and cancelled/background contexts retain the same config and
fixed socket. The prior independent V1 canonical-domain extension/V2 refusal test
also passes. These are unit checks, not runtime isolation proof.

The second command ran against an actual local Docker29.9.2 client/server. This
reviewer built a unique disposable FROM scratch image from the repository's
synthetic Go probe, with no network/pull or owner source/credential input. The
real constrained create/inspect positive control and missing-field/foreign-label/
known-ID-mismatch refusals passed. The test removed its exact container; the
reviewer removed the uniquely labelled image's own tag. No agent process was
started by this test. It does not prove effective freezer/kernel isolation.

Evidence directory: `/workspace/scratch/anv-runtime-client-review-ih4mzm73/`.
`unit.log`, `real-inspection.log`, `source-sha256.json`, plus the isolated
`repo/internal/guard/review_backend_schema_test.go` and
`repo/internal/approval/review_backend_boundary_test.go`.

Source SHA-256 (rechecked against main working tree after tests):

```text
5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030  internal/guard/backend.go
4e9386bbe9529ac5f90dc7293c7f2aef37eba061625f5abcb6a6820124b71ea4  internal/guard/backend_check.go
bd8c293a0686f7d0de9f07a3ae933f9902f6fe3e4bbcba9e52f26e31128e3f70  internal/guard/backend_acceptance_test.go
285ba6fdceed52fc3aec8a7da1f7b3119e9c30146930a5dd2a4101ae853d2aa4  internal/guard/guard.go
b33671c7a5227e1209c9a7a0856ff42064d2a9e8599a70f2a6d14f5e12229b88  internal/guard/work.go
ebac51a2b5e473e662cbae7be0ab0da2953ab888d96907de37ec53e604296ba5  cmd/anv/main.go
719816e7fb9405b46442a524b7195c80cc6f4fa77f4fc7627412ab7b089fcde7  harness/workspace.sh
2d7dc4a529d6dfe1bbe82da75410999f0d85f2c08bc1c497725d3cc4db0752b0  harness/isolation.sh
```

## Remaining scope

Hosted exact-candidate Docker workspace/backend-check, actual signals, expiry
and full regression reruns are pending. The real cancellation and expiry tests
skipped in this review's ordinary unit run; no claim is made that they passed
here. The local missing-freezer/backend-check outcome reported by the main agent
was not independently rerun by this reviewer. No Podman production selection,
Podman VM, desktop, WSL2, online-agent, portable trusted-injection or full80-gate
product completion is attested. Early backend design gates in the separate
2988aae design report remain applicable as those features are implemented.
