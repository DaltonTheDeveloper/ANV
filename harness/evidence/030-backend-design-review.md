# ANV common-backend protocol design review

Date: 2026-12-01. Baseline: `2988aae9153e06200d88706896fccd5da9407c7b`.
Independent read-only review of existing Docker guard/workspace/approval code,
backend proposal supplied by the implementation agent, threat/owner/workspace
design documents and the full-product contract. Reports and disposable fixtures
were written only under /workspace/scratch. No production changes, commits,
pushes, deployment or credential access. Synthetic data only.

This is an early design review. Podman selection and desktop VM support are not
implemented at this baseline. No new critical/high implementation finding was
established by this bounded review; the gates below concern admission of the
proposed paths and must not be described as tested implementations.

## Assessment

An immutable typed client carrying explicit backend/transport/configuration
through normal and independent cleanup contexts is appropriate. Do not transport
backend selection in context.Value, reread ambient defaults during an operation,
or retry a failed operation against another engine. Preserve Docker V1 trusted
execution as an explicitly Docker-constructed route. Common secret-free guard
and workspace interfaces can share lifecycle code; they must not make a backend
parameter an unsigned authority field for existing secret-bearing plans.

### D1 — Service configuration must be controlled as well as the client

A fixed trusted CLI, a sanitized environment and an owned Unix socket do not
establish the settings used by an already-running Podman service. Server-side
containers configuration, automatic mounts, hooks, runtime selection, environment,
namespace defaults and storage settings can survive a clean remote client.
The proposed dedicated-service setup is the right response, but needs an actual
provisioning/ownership contract and refusal tests before production selection.

Require an explicit absolute local endpoint; no inherited connection names,
remote URLs, SSH agent, registry auth, project configs, client HOME defaults,
client proxies or automatic config search. Verify trusted ownership and safe
permissions of executable, endpoint and containing configuration paths using
native rules. Do not mistake endpoint ownership for cryptographic server identity.
A provisioned service generation, storage namespace and immutable configuration
identity should be recorded in the owner-only operation record. Unexpected or
unverifiable setup is blocked, not silently attached to another service.

Pin the effective service configuration and approved runtime/hook policy. A
remote client can only audit what the service/API exposes; when those defaults
cannot be established reliably, require the controlled setup instead of claiming
that env sanitization disabled them. Never run service setup with automatic sudo
from product code. Rootful CI is explicit test setup and proves that setup only;
rootless/controller-delegation behavior needs its own actual evidence.

### D2 — Use explicit, versioned inspection adapters and actual capability tests

Docker inspect and Podman native/compatibility inspect are not interchangeable
security schemas. Normalize a strict set of required fields through separate
adapters and verify field presence/type, valid enums and version support.
Do not accept a missing PID/UTS/security field as a Go zero value meaning safe.
Bound JSON/output capture and reject malformed, ambiguous or unsupported results.

At baseline, Args requests memory/CPU/PID limits, but inspectProfile does not
read those resource fields, and builtin seccomp is checked at daemon level.
Its Docker default PID/UTS empty-string convention is specific to that engine.
This is a static validation-coverage observation, not proof that the current
trusted Docker daemon ignored flags. Do not copy these assumptions as proof of
Podman equivalence. Verify accepted resource settings and their actual kernel
values, per-container seccomp/NNP/capabilities, and private namespaces.

Before accepting source, prove an effective freeze/unfreeze round trip and
bounded private tmpfs workspace on the actual selected service. After execution,
freeze the whole process tree and verify paused state before export. Use a
synthetic heartbeat/detached-child positive control to establish effective
freezing, rather than only accepting the CLI exit code. Unsupported controller,
freezer, seccomp, namespace or memory-volume behavior must refuse; no live-export,
disk-workspace, host-bind, privileged or namespace-sharing substitution.

Require UID/GID65534, zero effective/permitted/bounding/ambient capabilities,
NNP, approved seccomp, root read-only, private PID/UTS/IPC/cgroup/network, explicit
resource budgets, no extra devices/ports/mounts/image environment/healthchecks.
Where engine-specific JSON reports these differently, prove the normalized
meaning with actual in-container/guest checks. Image IDs are local immutable
identifiers in the pinned engine; no mutable tags, automatic pull or cross-engine
lookup. Preserve the reviewed image's environment/volume/OnBuild restrictions.

### D3 — Transaction lifecycle and recovery must retain the exact client identity

The same immutable client must own create, inspect, start/exec, freeze, export,
stop/remove and volume cleanup. Cleanup receives independent bounded contexts
but retains the same transport and private client config until all cleanup is
finished. A cancellation or transport failure never permits engine fallback.

Persist a private, create-only operation journal before creating resources:
transaction token, backend, endpoint/provisioned service generation, policy
version, selected immutable image and exact created IDs/names. Store no values,
secret-bearing inspect output, auth material or project credentials there.
Record state transitions durably enough to distinguish incomplete operations
from successfully absent resources after a crash. Resume/recovery must confirm
backend/service identity; inability to confirm becomes a specific recovery task.

Match the random transaction label, exact generated name and immutable container
ID before removing that ID. For volumes, additionally match exact driver,
options, mountpoint and label, and remove only after the owned container is gone.
Never blanket-prune resources or delete all labelled runs. A foreign label or
active concurrent run is a refusal. Distinguish proven absence from failed
inspection; neither a missing CLI nor disconnected service proves cleanup.

Exercise cancellation at every create acknowledgement boundary, including when
the service accepted a create but stdout/ID was lost. Cleanup failure must prevent
patch publication and record exact outstanding resources. SIGKILL/host loss still
requires recovery; do not claim a supervisor-independent expiry watchdog unless
one is separately implemented and tested. Windows needs explicit handling for
operation-specific CLI/SSH helper processes; cancelling an exec.Cmd alone is not
proof that a descendant tree stopped. Do not kill shared VM/service processes to
clean one transaction.

### D4 — Preserve the signed authority boundary through the refactor

V1 approval bytes bind canonical image/argv/keys/manifest/network/expiry/nonce and
use domain ANV-APPROVAL-1. There is no signed backend or transport selector.
Keep Trusted's V1 construction Docker-only even when the caller selected Podman
for secret-free work, and test that backend flags/config/env cannot reinterpret
it. Refuse unsupported combinations before secrets are delivered. Do not add a
new field to V1 and supply an unsigned default from ambient state.

Any future portable/container-secret approval needs a new explicit version and
domain binding backend/runtime-policy identity, relevant transport/VM identity,
immutable execution input, exact argv, selected keys, network policy, expiry and
nonce. Native trusted applications need their separate executable/bundle and
loader/process-tree protocol; they are not verified by this backend refactor.
Keep project values out of agent-controlled images/workspaces and out of all
backend diagnostic output. Separately limited online-agent auth is a different
input and must never be sourced from the project vault or host credential store
implicitly. It and online networking remain future unverified gates here.

## Required admission tests

All tests below use disposable synthetic source/markers, a reviewed local image,
and explicit dedicated test service configuration. Each expected denial needs a
working control; setup failure is not a successful isolation result.

| Area | Required positive/negative observations |
| --- | --- |
| Configuration | Clean dedicated service works; ambient client env/config/connection/auth does not change endpoint or container. A service with extra synthetic automatic env/mount defaults is rejected before agent start. Unknown/uncontrolled service setup is blocked. |
| Inspection | Real supported Docker and Podman JSON fixtures normalize correctly; missing/wrong-type/unknown security fields are rejected. Actual probe agrees with normalized UID/caps/NNP/seccomp/namespaces/resource settings. |
| Workspace | Named new tmpfs is bounded, private and owned correctly; root is RO; no owner path/socket/home/repository bind exists. Freeze stops main and detached-child activity; safe selected file export works only after verified freeze. |
| Isolation | Control reads synthetic host marker/env and reaches a synthetic network server; guarded run cannot. Direct/language/subprocess/process-inspection/link cases use the required full-contract assertions. No external target or real credential is needed. |
| Authority | Existing Docker V1 approved control still works, and tamper/replay/expiry/multiline refusals remain. A Podman selection cannot redirect V1 trusted execution. Future authority version/domain is refused until implemented. |
| Lifecycle | Cancel before/during/after accepted create; interrupt exec/export; simulate service disconnect/restart; exact recovery succeeds when legitimate, refuses foreign/ambiguous records; unrelated active containers/volumes survive. No patch on incomplete cleanup. |
| Detection | Neither engine installed, installed-but-inaccessible socket, wrong owner, unsupported version/controllers, VM stopped and unavailable virtualization produce accurate guided setup or refusal; no automatic privilege escalation or weakened fallback. |

Run the existing real Docker isolation/workspace/signals/expiry drivers against
the exact refactor candidate as regression gates. Add actual Podman native probes
first, without enabling product selection based solely on equivalent-looking
flags, client mocks or recorded JSON.

## Cross-platform requirements

| Environment | Required distinct proof |
| --- | --- |
| Linux amd64/arm64 | Actual native client+service/runtime, both claimed root modes, cgroup controller delegation, effective freezing/tmpfs/seccomp/resources, all isolation/lifecycle controls. Rootful hosted proof does not verify rootless. |
| macOS amd64/arm64 | Native host client plus real Podman VM/guest/runtime versions and native architecture; controlled VM transport/config/storage/shares; actual export/freeze/cancel/recovery. Host namespaces must be compared against the relevant VM guest, not unrelated macOS IDs. |
| Windows amd64/arm64 | Native client, native protected ACL/path/loader trust, real selected VM provider/guest and architecture, actual process-helper cancellation and runtime controls. A POSIX root-owner predicate cannot stand in for Windows executable trust. |
| WSL2 amd64/arm64 | Actual WSL2 kernel/distro and architecture, effective nested cgroups/freezer/namespaces/network, correct private key/storage filesystem behavior and exact backend endpoint. A generic Linux run is insufficient. |

Desktop executable trust must use a documented native installation policy.
Conventional Windows and some macOS user-installed Podman paths cannot satisfy
literal Unix root ownership. Support an explicit reviewed native protection and
binary-identity policy rather than silently relaxing the Linux rule or leaving
advertised desktop paths permanently unsupported. VM auto-shares/forwarding must
not become agent-visible mounts or alternate container networking. Record host,
guest, runtime and image architecture and translation separately; emulation is
not a native architecture gate.

Probe unsupported hosted virtualization honestly and provide runnable legitimate
native/self-hosted setup steps. Linux probes are progress and cannot close the
native desktop/WSL2/backend/online cells of the fixed80-gate contract.

## Actual reviewer checks and limits

No Podman command was installed in this review environment at inspection time.
No Podman runtime, VM, Docker daemon or full-product isolation check was run by
this reviewer in this phase. In an isolated exact-baseline checkout:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off GOWORK=off \
GOTOOLCHAIN=local /workspace/scratch/toolchain/go/bin/go test -race -count=1 -v \
  ./internal/guard ./internal/approval
```

Exit0. Unit/archive/policy/signature tests passed. Real cancellation and expiry
tests explicitly skipped because no synthetic runtime image was supplied; those
skips are not runtime evidence. An additional independent synthetic approval
regression passed: valid V1 control verifies; adding backend/transport/profile/
service_generation fields or changing to unsupported V2 is refused. This proves
the current decoder/domain boundary only, not future dispatch behavior.

Evidence: `/workspace/scratch/anv-backend-design-review-k8qwlfg4/baseline-unit.log`.
Runnable independent test: same directory, `repo/internal/approval/review_backend_boundary_test.go`.
Actual environment: UID1000, Linux x86_64, Go1.27.4 linux/amd64. Keep all affected
new backend/native/online gates pending until exact-candidate actual tests pass;
this report is neither final review nor release authorization.
