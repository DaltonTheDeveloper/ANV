# Early review: typed authenticated Podman operations

Baseline: `af8cf863d0b2e1dc4ed5839b0eeb63e97aa54800`, branch `feat/anv-v0.1-verification`, clean before and after review. Scope: proposed first internal image/volume/container operation increment and optional runtime-command abstraction, before runtime selection/integration. Read AGENTS.md, PLANS.md and PODMAN_WORKSPACE.md, especially planned sequence lines 133–169; inspected the relevant existing transport/profile/Work/recovery contracts and locally cached upstream Podman v4.9.3 handlers. No new implementation exists in this review, so the items below are required design decisions, not demonstrated vulnerabilities in implemented mutating code.

## Findings and required contracts

1. **High-impact ambiguous-mutation outcome must remain explicit.** A timeout, cancellation, EOF, malformed receipt or failed post-request identity check does not prove that create/start/freeze/remove did not happen. A create can commit after cleanup has already observed 404. Register cleanup intent before mutation; preserve transaction/name and any returned candidate CID separately from permission to proceed. Never automatically retry creates or turn an immediate absence observation into completion for an unacknowledged create. Resolve only through the original service and independently validated exact resource identity; otherwise retain unresolved state. Cleanup gets its own bounded context and the same selected authenticated client. Required tests: accepted create with lost/truncated reply, post-check failure after acceptance, cancel during body/request/response, delayed commit after an initial absence probe, and cleanup refusal on changed service. A fixture must not leave an unknown resource and claim cleanup success.

2. **Typed operations must bind destructive requests to owned resources, not merely authenticated service transport.** Keep `a.dial` as the actual request connection with pre/post identity checks, no CLI reconnect, redirects, proxy, TCP, ambient endpoint or automatic mutation retry. Bind container actions to a validated full native CID plus exact transaction/name/image; use generated names only in a separate, exact interrupted-create reconciliation path. Derive image and volume names independently rather than trusting response-selected IDs/names. Refuse preexisting volumes (`IgnoreIfExists` must remain false), replacements, partial IDs, foreign labels and changed volume path/identity. Removal must never enable dependent-container deletion, implicit volume deletion, prune, ignore-unknown or force-volume semantics. Confirm exact container absence before separately removing its exact owned tmpfs volume. Libpod start can start dependencies; the strict empty Dependencies/no-pod profile is consequently required before start, not only before source copy.

3. **Raw API schemas differ from CLI schemas; do not relax validation to bridge them.** Existing `validatePodmanInspection`/`validatePodmanVolume` expect CLI one-element arrays (`podman_profile.go:139–147,209–214`). Raw Libpod inspect/create return JSON objects. Add an explicit bounded object adapter, or share a strict decoded-object validator while preserving each entry point's shape. Reject duplicate/escaped-equivalent keys, missing/null/type-invalid required fields, trailing data, oversized/nested JSON and foreign IDs. Validate create receipts and unexpected warnings; inspect the resulting exact resource before use. The create spec must contain reviewed fixed fields, not caller-supplied arbitrary maps or inherited defaults. Pin native image OS/arch/full ID, canonical image env/no volumes/on-build, explicit non-root security/resources/namespaces/no auto tmpfs and exact named tmpfs. The workspace `/work` and HOME/TMPDIR profile needs its own exact variant: the current discovery pre-start validator deliberately requires `/` and HOME=/.

4. **Status/body/absence handling must be endpoint-specific.** Upstream v4.9.3 returns 201 with JSON for volume/container create; inspect returns 200 with an object; start/pause/unpause and volume DELETE use 204; start also has an already-running 304; Libpod container DELETE returns **200 with removal reports**, unlike Docker's 204. Require exactly the expected report/ID/error shape and independently verify absence. Treat 304 or other state mismatches as refusal unless an explicitly defined reconciliation verifies the expected state. Authenticate and strictly classify 404 for the exact known route/resource; generic failures, conflicts, unavailable service and malformed responses are not absence. A generic “all 2xx means success” helper or reuse of the JSON-only GET helper is insufficient. Bound requests, response headers, success/error bodies and deadlines per operation; build paths and query keys from fixed enums and validated full IDs/generated names, never raw URLs or raw query fragments. Keep deletion options explicit and narrow.

5. **The optional command abstraction needs an outcome contract before integration.** Preserve Docker's current environment/socket/executable, stdin/stdout/stderr routing, Output's partial bytes on error, exit status and error classification, context cancellation and same-client background cleanup. Existing Work explicitly recognizes `*exec.ExitError`, accepting agent exits 1–124 for patch review while refusing transport/signal/setup failures (`work.go:217–226`). A new HTTP implementation will not naturally provide that concrete Go type: define a backend-neutral exit outcome without collapsing HTTP success, interrupted exec or unknown status into exit zero. Keep Docker's wrapped error compatibility where applicable. Borrowed stdin must never be closed. Upgraded exec framing, stdin half-close, blocked input, bounded frames, output failures and cancellation require their separate tests before adding exec/archive support. V1 secret stdin/approvals and Docker trusted execution must remain Docker-only. If this increment implements only resource operations, deferring the command refactor avoids making unrelated production behavior part of its proof burden.

## Acceptance boundary

No production selector or Podman runtimeClient/Work/Trusted/recovery admission is approved here. A safe first increment can remain internal typed resource operations with isolated tests and later bounded implementation review. Synthetic native amd64/arm64 lifecycle acceptance must subsequently test exact create/inspect/start/freeze/unfreeze/remove behavior, positive controls, foreign/tampered resources and interruption/cleanup failures. Existing source `2d69d6d` known-CID kernel proof in evidence055–056 is separate and was not rerun by this review. Runtime integration still must perform full pre-start validation and the actual running/frozen transitions, retain the same measured PID lifetime/service/volume, and remeasure frozen state before intake/export as specified. All 80 full-product gates remain pending in their complete scopes.

## Independent checks

- `git rev-parse HEAD` matched the baseline above; `git status --short` was empty; `git diff --check` exited 0.
- `env GOTOOLCHAIN=local GOPROXY=off ANV_PODMAN_SERVICE_PROFILE= ANV_PODMAN_PROFILE_INPUT= /workspace/scratch/toolchain/go/bin/go test -race -count=1 ./internal/guard -run '^TestPodman(NativeCapturedProfiles|ProfileRefusesMetadataFaults|VolumeRefusesHostOrForeignStorage|LivePIDRequiresExactNativeState)$'` — PASS, exit 0, 1.702s, Go1.27.4 linux/amd64. These are existing synthetic parser/identity tests, not new operation/runtime acceptance.
- No product edits, sudo, daemon, network execution, real credentials, commits, pushes or delegation. Only the report was written outside the repository. No full-product or mutating implementation attestation is made.

## Exact source hashes (SHA-256)

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
7bfc6520450f12ac0033eff01bff417863737bc1f1880a826296edef90876691  docs/design/PODMAN_WORKSPACE.md
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30  internal/guard/podman_api_linux.go
722834aece365c7d55c1c91b58d5c0224a7ad3a94675ff24cba5983e0f46f690  internal/guard/podman_profile.go
36665c8788719568b16d7eb05d2bdea238211c2fc81319135d1ebe30cddcb272  internal/guard/kernel.go
5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030  internal/guard/backend.go
53ab13df9afffa1065e5f3e5e9b30a3b6d01df440144809fed2649afd3a041ae  internal/guard/work.go
285ba6fdceed52fc3aec8a7da1f7b3119e9c30146930a5dd2a4101ae853d2aa4  internal/guard/guard.go
0bf4c1959ad1c80f1da6e059c06b641113de5ed15eb57ce224121c5ea87e8920  internal/guard/journal.go
b9bea85b275661861f65928ef16af5703543cf74b41ffc8fa1652e374d10465d  internal/guard/recovery.go
```

Selected locally cached upstream `github.com/containers/podman/v4@v4.9.3` handler hashes (relative to its module root):

```text
a22a5625af0c71293792703b17dfffb3123183dc6c6dfa0c991b15791b4eeba1  pkg/api/handlers/libpod/containers_create.go
a662a6ed6609803105bc1958f329cccc8c9d51af1b29994472bed9b627d41709  pkg/api/handlers/libpod/volumes.go
0bf33c1bd5cb5cc31f7c1e76bb76e683d9f25c60f470e27a36d536509891997b  pkg/api/handlers/compat/containers.go
465112c2e034a477757aaf1a874047f002b42ec1c7adb61a8617bdfcd9fba5d0  pkg/api/handlers/compat/containers_start.go
d9b2109f50980856c008db31a9fe3822b31b20e552d9ed18f641e342a9f3605d  pkg/api/handlers/compat/containers_pause.go
6414f6842737d722507a49feddfa095934ad995a45a336d7f15e4c623b24966f  pkg/api/handlers/compat/containers_unpause.go
```
