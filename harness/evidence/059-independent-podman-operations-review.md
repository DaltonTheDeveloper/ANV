# Bounded implementation review: direct Podman resource operations

Baseline: `af8cf863d0b2e1dc4ed5839b0eeb63e97aa54800`. Scope: uncommitted internal source-free image/volume/container lifecycle primitives, fixed sleeping workspace inspection variant, synthetic managed fixture and native component-test markers. The review used copied tracked/untracked files in `/workspace/scratch/anv-operations-review-axtfb5m7`; no shared product file was edited. Six in-scope files were refreshed after notified fixes, and final snapshot hashes matched the shared source hashes below. Reviewer-only tests exist exclusively in that scratch copy.

## Result

**No remaining confirmed high or blocking defect found within this bounded internal, source-free increment.** One low-severity API-contract correction was reported and independently reverified. This is not production Podman admission, actual native lifecycle acceptance, common recovery approval, or final full-product review. The full all-80 completion gate remains pending.

### Reported correction — resolved

The initial container deletion route used `v=false`, which Podman4.9.3 handles as the Docker-compatible volume option; its Libpod branch reads `volumes`. The current default was false, so no destructive expansion was demonstrated. Final `podmanEndpoint` explicitly sends `depend=false&force=true&ignore=false&volumes=false`. The wire test checks that exact route, and the final independent race-enabled run passed. Upstream handler behavior was checked from the locally cached v4.9.3 source, without network access.

### Reviewed properties

- Each typed request uses the retained API's actual authenticated `a.dial` connection with pre/post service identity checks. Operations have fixed methods/routes/statuses, bounded JSON requests and response/header sizes, deadlines, no redirects/proxy/TCP fallback/idempotency headers, and no application mutation retry. Unlisted targets, partial IDs, path/query injection, malformed bodies and unsupported responses refuse.
- The lifecycle reserves attempted state before create. Transport/status/truncated-response/postidentity failures remain unknown; cleanup refuses an unacknowledged create even if it could currently observe absence. The delayed-commit test demonstrates the reason for that barrier. A valid CID receipt is retained before later warning/profile refusal, but ownership is re-inspected before action. Unknown outcomes are not silently retried or called rollback.
- Container actions use full native CID, exact independently retained name/image/transaction, no pod/infra/service/dependencies, and the exact named tmpfs binding. Start additionally rechecks complete pre-start policy. Removal validates receipt/report identity, checks actual exact-container absence, then validates and separately removes only its exact non-force volume and establishes absence. API objects are explicitly wrapped for the existing strict one-element CLI-profile entry points; nested arrays, wrong shape, duplicate keys and missing/null required fields are not admitted by the adapter.
- The separate workspace variant requires `/work`, exact HOME/TMPDIR/HOSTNAME/PATH, `/bin/sleep 3600`, and disabled healthchecks. Image Volumes is now only absent/null/empty object; OnBuild only absent/null/empty array; configured image healthchecks refuse. The fixed create spec explicitly disables healthchecking, proxy/environment inheritance and automatic writable tmpfs. Its maps/slices are rebuilt for each call: mutating a returned spec does not change a later independent spec. Constructor-derived resource fields remain internal; actual changed-expectation acceptance controls are separately gated on the real service.
- The managed fixture reserves the lifecycle name/volume before mutation. Final `lifecycle_pending` is cleared only after all lifecycle/measurement/absence assertions succeed. Any incomplete or ambiguous lifecycle forces cleanup failure and retention of the profile, even after best-effort exact administrator cleanup, so premature absence cannot produce a cleanup-success claim. The API acceptance result is explicitly classified source-free, with no workspace admission. The native driver separately requires the four component PASS markers and does not relabel those as privileged lifecycle proof.

## Independent checks and limits

Go toolchain: `/workspace/scratch/toolchain/go/bin/go` (Go1.27.4 linux/amd64). Final isolated command:

```sh
env GOTOOLCHAIN=local GOPROXY=off ANV_PODMAN_SERVICE_PROFILE= ANV_PODMAN_OPERATIONS_IMAGE= ANV_PODMAN_OPERATIONS_TRANSACTION= /workspace/scratch/toolchain/go/bin/go test -race -count=1 ./internal/guard -run '^Test(Review|PodmanOperation|PodmanDelayedCreate|PodmanImageAndWorkspace)'
```

**PASS**, exit 0, 1.165s, after the final query/schema/fixture edits. Covered all four new product component tests plus reviewer-only tests for fresh spec map/slice ownership; explicit fixed environment/tmpfs/health settings; missing/null/nonempty Dependencies; enabled or malformed healthchecks; object/CLI-array separation; and image-healthcheck refusal. The initial copied operation suite also passed before the correction; the final result above is the operative source-matched verification.

Python `ast.parse` of both changed harnesses passed without running them. An isolated AST execution of the exact `lifecycle_pending` finalizer guard confirmed pending state sets `cleanup_ok=false` and records the unresolved error. Manual review checked that later retention/removal branches preserve this failure. This is a component guard check, not a daemon-teardown experiment. Shared-tree `git diff --check` exited 0.

No sudo, daemon, TCP/external network, real credentials, product edits, commits, pushes or delegation were used by this reviewer. The opt-in actual lifecycle test was inspected but not executed. Host/native proof for this new direct lifecycle remains pending. Historical source `2d69d6d` kernel evidence055–056 was not rerun and is separate. There is no runtime-command refactor or production selector here; Work, Trusted and recovery remain Docker-only. Podman exec/archive streaming, source intake, persistent V2 journal/recovery, runtime integration, VM/online/native/full-product gates and their final reviews remain unapproved by this report.

## Exact final hashes (SHA-256)

```text
8aeb2171576ff3bbdf6f2625bfc766244c216ad3b6d28da17815920acf7fc968  internal/guard/podman_operations.go
70cb1762c718dca07a09f11c0310df16ffa075d9d5ed8ef772e703ac4dc8504d  internal/guard/podman_operations_acceptance_test.go
6468ab5e5c03108be9687b5d6839f2034774f2b4b6fb058a843408790655a5e1  internal/guard/podman_operations_test.go
3adb419ffbe7df8f9e9bf30919e52a1943937260b338ce2f7f9841024bb5d7c9  internal/guard/podman_profile.go
e8f392f660042dc0d93116b10d3392c50cc92f20fb6446d59d9fc7d4447e1e74  harness/podman_discovery.py
2929c6c06cb60392e9ccf33cbb6167b9232e6003968bfd71416c43ca85d57b24  harness/native_core.py
035a4c1fb169ef4c7c1983c2f78834ca63a68254318cbe24c5e6fa528be2086b  internal/guard/reviewer_operations_test.go (scratch-only reviewer tests)
```

Context transport and Docker preservation were read from baseline `af8cf86`; their hashes remain those recorded in the preceding early review. The initial operations file at `0cb5607c8c0cc1177c66972018f45c7d0ba7764db3e5de857d5cf174195dbea0` contained the reported deletion-query issue; the final operative hash is listed above.

## Final narrow addendum: bounded candidate receipts

Independently reviewed the subsequent two-file delta in updated isolated copies, without shared edits. This addendum supersedes only the `podman_operations.go` and `podman_operations_test.go` hashes above; the other four product/harness hashes are unchanged and were compared again with shared source.

`podmanExchange` now returns at most the already bounded response bytes alongside a mandatory failure on truncated reads, failed postidentity/encoding checks, wrong status and malformed JSON. Oversized responses retain no bytes. The manager extracts `candidateCID` using the strict duplicate-rejecting object parser and full native lowercase-hex ID check before handling the operation error. Failed operations return before assigning authoritative `cid` or `containerAcknowledged`. Candidate state is never referenced by ownership, transition or removal; removal still immediately refuses an attempted but unacknowledged create. A successfully bound CID receipt can be acknowledged before later warning/profile refusal, as previously reviewed; that acknowledgement alone does not permit execution without ownership and pre-start validation. No retry, fallback or new reconciliation authority was introduced.

The updated product tests cover preservation after postidentity failure and the late-commit removal barrier with candidate state present. Added a fourth scratch-only reviewer test covering bounded candidate preservation with mandatory error for wrong-status and truncated-wire responses; malformed/null/partial/uppercase/duplicate/trailing candidates; oversize discard; and inability of a candidate-only lifecycle to authorize removal.

Reran the exact race-enabled command recorded above against the updated snapshot: **PASS**, exit 0, `internal/guard` 1.151s. This includes the four product component tests and all four scratch-only reviewer tests. `git diff --check` again exited 0. No new confirmed defect found in this narrow delta. No daemon, native lifecycle, source intake, recovery or full-product claim is added.

Latest exact SHA-256 hashes:

```text
dae38f55d22e54cdd716b15339bc6edfed5f6e2d9c2d4b640092fa97d8bd37cf  internal/guard/podman_operations.go
307fd0179deaaccba3d5537ee9127a96038d2c0e2fa432538bb73117273eb49f  internal/guard/podman_operations_test.go
3e8b6e4474ce694eae802f0ed409ac69e6b43016ee431a10d853e729d93cd279  internal/guard/reviewer_candidate_test.go (scratch-only reviewer test)
```

## Native-failure evidence and narrow removal-timeout addendum

Reviewed the first native attempt at source `62632ee7d513d24665a8488b218d943c277400ac` and the subsequent two-line source/test change, using updated isolated copies. Both downloaded artifact ZIP digests were independently recomputed and matched the manifest. Parsed their `backend-managed-out/discovery.json` records without running any privileged command.

Both amd64 and arm64 lifecycle tests failed at direct exact removal/absence, followed by unresolved cleanup. Before that failure, create/full pre-start/collision/changed-ownership controls were true, and five same-process snapshots `[false,false,true,false,true]` each had all eight kernel checks true. Administrator post-failure inspect recorded `State.Status=stopping` and `Config.StopTimeout=10`; later exact CLI container and volume removals returned zero. Both reports correctly retain `qualification_pass=false` and `exact_fixture_cleanup=false`, including the unresolved-profile barrier. The failed `62632ee` attempt remains failed; these observations do not certify its lifecycle.

The raw API error in the retained test output is generic unresolved mutation. No actual HTTP status, response or detailed transport error was recorded for that failure. Therefore a specific header-timeout diagnosis is **not established**. The observation is consistent with an avoidable grace-wait hypothesis: cached Podman4.9.3 `compat.RemoveContainer` forwards the optional timeout pointer, and `libpod/runtime_ctr.go` uses the container StopTimeout unless that pointer is provided. The client has a three-second response-header deadline.

The sole implementation change adds `timeout=0` to the existing exact full-CID force DELETE:

```text
?depend=false&force=true&ignore=false&timeout=0&volumes=false
```

This removes the configured grace wait without changing ownership checks, targets, dependent/volume/ignore settings, authentication, request bounds, unknown-create or candidate-receipt barriers, or production admission. Other stop/reap/engine latency may still exceed the response deadline; this review does not assert that the change resolves the native failure. Actual native amd64/arm64 retry is required.

The updated route test and all four product component tests plus four scratch-only reviewer tests passed under the same isolated race command recorded above: **PASS**, exit 0, 1.228s. The two snapshot hashes were compared again with shared source and match. `git diff --check` exited 0. No daemon, privilege, network or product edit was used by this reviewer. No new confirmed boundary defect was found in this narrow fix.

Latest operative source hashes, superseding the preceding two-file hashes:

```text
c3e9e22e10fddc40b72bf98eff8808fda99a41a249715d80a02d483c9a106326  internal/guard/podman_operations.go
be3f55214c3d7056b1d377ad1c60690528ee420fc8ff49e9f428f0c28744c5df  internal/guard/podman_operations_test.go
```

Reviewed evidence/source SHA-256:

```text
d489e97a63755194d74cf0d4b499077aa372fd7e29c35bec3bbfd97dc33dd2d1  /workspace/scratch/anv-operations-first-downloads.json
773f9b33d6ce89bb18435c6ceb321328922825382640fd8e37f27275edb638ba  /workspace/scratch/anv-operations-first-143205961878.log
4cf97cb5db490a575155dead6cf9c963db067b4326ab972e6a582749036624b0  /workspace/scratch/anv-operations-first-143205962164.log
cfbb969a4dfd7af6beee0d646d8898364463380878a958763523e991fe1fedf1  artifact15569655581 podman-discovery-arm64.zip
51e8bb0129138b5a63e81ab100e9f5fdd1aa8c5cfbc01bc43307c9d7c94a6af7  artifact15569031411 podman-discovery-amd64.zip
8916d514ad29d71899ffd2162eacf1bbb05b15239c1767f24d89d207d3d105d0  Podman v4.9.3 libpod/runtime_ctr.go
0bf33c1bd5cb5cc31f7c1e76bb76e683d9f25c60f470e27a36d536509891997b  Podman v4.9.3 pkg/api/handlers/compat/containers.go
```
