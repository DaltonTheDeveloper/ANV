# Bounded early Podman workspace design review

Reviewed 2026-12-02 UTC, baseline `03a92ca851fcc619b5ee68ed8a378c6bfb7ea2ef`, with untracked `docs/design/PODMAN_WORKSPACE.md` at the hash below. Read-only review of the proposed design and existing backend, workspace, controlled-service, journal and recovery contracts. The Podman workspace implementation does not exist at this baseline. These are design gaps to resolve before admission, not demonstrated exploits or findings against an implemented Podman client. Full-product status remains **BLOCKED**.

## Findings

1. **Request transport binding is unspecified (potential high impact; admission-blocking until resolved).** PODMAN_WORKSPACE.md:13–18 requires exact live Unix peer identity on every operation, but does not say how the authenticated connection is bound to the connection actually used by the request. A separate SO_PEERCRED preflight followed by a CLI reconnect has a check/use window: the verified process/socket/attempt can disappear before the CLI connects. Per-operation checks, an unchanged client object, and a busy service lease by themselves do not close that window. The existing supervisor holds an exclusive lease (podman_service.go:526–533); checking that it is busy does not reserve the service for the client. Bind validation to the actual request connection, or define a lifecycle synchronization protocol that prevents replacement throughout the operation, including cleanup. Retrying must never silently dial a replacement. Require an isolated deterministic replacement-between-check-and-use refusal test and an actual service-change test. Root compromise is outside this review; this concern is the promised service-generation continuity during lifecycle changes.

2. **The trust source for effective kernel checks is unspecified (potential high impact; admission-blocking until resolved).** PODMAN_WORKSPACE.md:20–27 correctly requires kernel/resources/freezer checks before source intake, but does not define a measurement the selected image cannot fabricate. The existing parser is explicitly pre-start metadata only (podman_profile.go:139–150); discovery uses a known synthetic probe and cannot establish trust in a future arbitrary image's output. Use host-side kernel observations tied to the exact container process and its birth identity, or a separately trusted control whose bytes cannot be supplied/replaced by the image. Establish the current PID, private namespaces, effective UID/caps/NNP/seccomp, actual cgroup limits and effective freeze before copying project data or opening program input. Missing/inconsistent observations must refuse; a fabricated image response or only a daemon Paused flag must not satisfy the control. Specify negative controls for spoofed probe output, changed/reused PID, missing kernel fields, ineffective limits and ineffective freezer.

## Implementation review checkpoints

- Backend dispatch must cover ownership, paused-state, presence/absence and journal completion as well as create/inspect/volume. Current Work cleanup uses generic `ownedContainer` and formatted state (work.go:155–169); recovery and journal completion are explicitly Docker-shaped (recovery.go:11–83, journal.go:152–188). Adding only a Podman constructor to the current interface is insufficient. Keep strict bounded Podman schemas on normal cleanup and recovery, and refuse unknown listing failures as absence.
- Preserve a closed version/backend/endpoint combination: V1 journal and trusted approvals remain Docker-only; V2 Podman intent is cleanup authority, never a Podman trusted-run approval. Validate canonical identity inputs independently before accepting a digest. Test mixed-version/backend records, missing acknowledgement windows, active transaction leases, service changes before each mutation, changed/foreign IDs and volumes, failed cleanup, retained records, and Docker regressions.
- The design's fresh labelled tmpfs, exact immutable-ID cleanup, retained unresolved state, independent background cleanup contexts, no live-copy fallback and explicit native rootful scope are consistent with the existing boundary. No additional scope expansion is recommended.

## Commands and outcomes

Static reads and searches only. `git rev-parse HEAD` matched the baseline above. `git diff --check` exited 0. `git status --short` showed only the untracked design document. No component/runtime tests, daemon, sudo, network, deployment, repository mutation, commit or push was performed for this design review. Prior evidence and hosted results were not independently rerun. No runtime isolation, implementation correctness, architecture acceptance or release-readiness attestation is made.

## Exact reviewed hashes (SHA-256)

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
cfe98774543f0f632be6d6b25adc6c164ce0f5a6deea6bf10993e4884cc451b7  docs/design/PODMAN_WORKSPACE.md
137c9e99679c708ae4ac91ba929386006ffa0c7ec68c1804d702fc53055f011f  docs/design/BACKENDS.md
133a14d181e5dddaf6fc07044d876034e1542e2d2b446697c0d2c9c0de679730  docs/design/PODMAN_SERVICE.md
809549a7d86384472680d3c76308da3d3e454f4d43fef4d68e2c143d7aef98a3  docs/design/RECOVERY.md
5951733af54b260acbe187b0ddc51ae33b65d505ec97092d66ac90c4db925030  internal/guard/backend.go
53ab13df9afffa1065e5f3e5e9b30a3b6d01df440144809fed2649afd3a041ae  internal/guard/work.go
b9bea85b275661861f65928ef16af5703543cf74b41ffc8fa1652e374d10465d  internal/guard/recovery.go
0bf4c1959ad1c80f1da6e059c06b641113de5ed15eb57ce224121c5ea87e8920  internal/guard/journal.go
6a87d8e684e9a1c8286cf432aa603c264030f193e30e95b1ee702270e816b3b1  internal/guard/podman_service.go
839f8edfd211f4ade0c016331fbe9253dc6db7792b34589a6ba21168e7faa023  internal/guard/podman_service_linux.go
0f57e698a369fe977a7b481f2a1f97e5fe790d7e5c0fe1fa17bbaa8771cb7391  internal/guard/podman_profile.go
```
