# Bounded authenticated Podman API implementation review

Reviewed 2026-12-02 UTC. The review began with uncommitted changes over baseline `03a92ca851fcc619b5ee68ed8a378c6bfb7ea2ef`. During review HEAD advanced to `b3b022a7329664476616592f7a5bd55ad9fb4e3d`; the ten implementation/test/harness hashes listed below were unchanged. No product files, commits or pushes were made by this reviewer.

## Result and scope

**No confirmed correctness or security-boundary defect found within this bounded read-only API increment.** This is not workspace/backend admission, real rootful-service acceptance, or final full-product review. Full-product status remains **BLOCKED**.

Reviewed `podman_api*.go`, their isolated and opt-in acceptance tests, the `serviceHostReadiness` refactor, `podman-service-check` CLI scope and managed discovery additions. Consulted the existing controlled-service, securefs and Docker-only Work/Trusted/recovery contracts. Also read locally cached Podman v4.9.3 route/version/info handlers and CLI info code to check schema assumptions; no module dependency or network access was added.

The previous separate-preflight/CLI connection gap is addressed for these read-only requests at the code/component level: `DialContext` returns the same Unix connection authenticated with SO_PEERCRED, socket identity, PID/birth, pinned executable and exact service argv. A new authenticated connection is used per request, and retained provision/attempt/lease/peer identity is checked again after the bounded response. There is no later CLI dial carrying the request. The constructor's initial identity-capture connection is not relied upon as authentication of a later request. Actual rootful-service proof remains separate and pending.

The request surface is closed to GET `version` and `info` on fixed versioned paths. The custom dialer only opens the explicit Unix socket. Proxy inheritance, TCP endpoints, redirects, compression and connection reuse are disabled. Headers/body, JSON structure and network request time are bounded. Production validation checks protected provision/config/tool/role identities, actual exclusive-lease exclusion, exact service attempt, native rootful scope and current peer state. Unsupported OS implementations refuse. The raw API/CLI distinction for `serviceIsRemote` is explicit and agrees with the cached upstream code.

`podman-service-check` accepts only the profile, does not read stdin/project/key/image data, and is excluded from key-file/runtime-state prefixes. Its status correctly says workspace admission remains disabled. The API type does not implement `runtimeClient`; Work, Trusted and recovery still construct Docker clients. The API acceptance test is opt-in and classified as service-only. Its changed-authority cases alter retained expectations; they do not constitute an actual service-replacement/lifecycle test.

## Outstanding boundaries

The early requirement for trusted host-kernel/PID/resource/freezer measurements **is not resolved** by this increment. No Podman source/auth intake, workspace execution, common recovery, mutating API, or V2 journal admission is implemented or approved by this review. Service metadata and transport authentication do not establish effective container isolation. Actual rootful amd64/arm64 checks, service-change/lifecycle controls, eventual workspace acceptance and final bounded implementation review remain required before their respective claims.

The component tests authenticate a private local Unix HTTP peer without a Podman daemon. They exercise the HTTP/authentication plumbing, not the complete production executable/argv/provision validation against a running rootful Podman service. The hosted acceptance test must close that separate proof gap.

## Independent validation

Toolchain: `/workspace/scratch/toolchain/go/bin/go`, reported `go1.27.4 linux/amd64`. Commands used `GOTOOLCHAIN=local GOPROXY=off`.

- `env GOTOOLCHAIN=local GOPROXY=off ANV_PODMAN_SERVICE_PROFILE= ANV_TEST_IMAGE= ANV_TEST_TRUSTED_IMAGE= /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./internal/guard -run '^TestPodman(API|AuthenticatedAPIService|Service)'` — **PASS**, exit 0 (`internal/guard` 1.209s). Covered canonical attempts, API/version/native/host refusal cases, same-connection Unix HTTP positive and negative controls, peer refusal before request, changed identity after read, redirects, oversized body/headers, duplicate JSON, HTTP error, deadline, unlisted resource, real lease exclusion and native process birth; controlled-service regressions also passed. `TestPodmanAuthenticatedAPIService` **SKIPPED** because no real service profile was supplied.
- `env GOTOOLCHAIN=local GOPROXY=off /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v ./cmd/anv -run '^TestRuntimeStateCLIInitializationAndScope$'` — **PASS**, exit 0 (`cmd/anv` 1.081s).
- Parsed `harness/podman_discovery.py` with Python `ast.parse` without executing it — **PASS**.
- `git diff --check` — **PASS**, exit 0. Final observed repository status was clean at `b3b022a`.

No sudo, Podman daemon, TCP/external target, real credentials, deployment, product edit, commit or push was used by the reviewer. The unit tests used isolated temporary files and AF_UNIX sockets only. Existing rootful/hosted evidence was not independently rerun. No fixes were requested, so there is no fix-reverification claim.

## Exact reviewed hashes (SHA-256)

```text
e3f06deb693c6ee994b32a5c6d1e510842c6183dd6755f66177b8a47c6e62144  internal/guard/podman_api.go
760d56c7ca989f2d5ac3c0691bea345ab12ab3add8d22938b3d0e5c8a95c7aa2  internal/guard/podman_api_acceptance_test.go
ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30  internal/guard/podman_api_linux.go
61cb488a6ac7926632fafe9d8d691e9a65ff1b2b6d453971c49165fc8c9b64e7  internal/guard/podman_api_linux_test.go
bc62f048ead3e9b40639b3ad2fd289f8036e3247a15b6050aadf019a942b57a6  internal/guard/podman_api_other.go
a11f1d78a250b424593245cd698f4252c4635f8f25ca23b347a1d8da083718e2  internal/guard/podman_api_test.go
25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b  internal/guard/podman_service.go
e75ca43d294dee20d54d0a905286bfda9f0554534d9222c1597fcd2259a49bfe  cmd/anv/main.go
b47b766bebc652d2b6353e0ecdf4dcfeb30f8df5856abfde29bae9f86f2b22ea  cmd/anv/runtime_state_test.go
537cb7500011db42f42976ff8f019fae455a09c396b03e2705d88d1671810248  harness/podman_discovery.py
dce891bd9b2c9c639b869d971b6e0875f669f626ef67a7395e85ed2ce4912980  docs/design/PODMAN_WORKSPACE.md
```
