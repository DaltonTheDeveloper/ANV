# Owner-portable guarded trusted applications

Architecture for the next implementation; no new secret execution is admitted by
this document. Native-host application launch remains unsupported. The keyless
`app-stage`/`app-check` bundle is preparation only and is not an execution grant.

The completion contract requires separately approved portable trusted-application
environment injection. This profile runs the owner CLI/vault natively on the
supported owner system and the reviewed application inside the pinned Linux
worker's guard. It does not assert execution of a macOS/Windows application on
that owner, native host confinement, a local VM/no-share property or completion
of the aggregate platform/backend gates. Those distinct requirements stay open.

## Roles and compatibility

Three authorities remain disjoint:

- Agent work receives reviewed public source plus, in online profiles only, a
  separately limited provider credential. It never receives project values.
- Legacy Docker V1 `plan`/`approve`/`trusted-run` keeps its exact format, signature,
  Linux-only runtime and existing limitations.
- New guarded application approval authorizes one reviewed immutable application
  image, exact argv and selected project values under an explicit new domain.

No `RunAgent`, `LimitedProviderAuth`, public work request, agent-only worker
configuration or work-plan kind can carry this grant or its selected values.
The new worker has its own configuration kind, fixed SSH command, profile/key
kind, administrator-enrolled public transport key and forced route. It must not
accept the coding worker's role/config/key documents. Missing or mixed domains
refuse before unlock/selected-value intake. There is no proxy or value-retrieval
command, agent PTY, automatic approval, enrollment, image pull or host fallback.

## Proposed owner commands

The role-specific setup commands are `trusted-app-keygen`, `trusted-app-profile`
and the fixed root-only `trusted-app-describe`/`trusted-app-worker` service pair.
Execution is a separate owner grammar:

```
anv trusted-app-plan PRIVATE APP_PROFILE PROFILE_SHA IMAGE MANIFEST KEY_CSV NEW_PLAN /application [args...]
anv trusted-app-approve PRIVATE PLAN REVIEW_SHA NEW_SIGNATURE
anv trusted-app-run PRIVATE APP_PROFILE PROFILE_SHA PLAN SIGNATURE PRIVATE_UNLOCK_KEYFILE
```

The new run route accepts an explicit native-private unlock FILE and reads it
lazily only after admission; ordinary stdin is unused. Do not add it to the
existing global `--key-file` recursion: that adapter reads the key before command
execution and would violate the new Ready-before-key-read ordering. Existing
`--key-file`, trusted-run and key-stream semantics remain unchanged.

## First complete profile

The first profile is `guarded-env-application-1`: Docker on a native root Linux
worker, offline network, immutable owner-reviewed image, fixed approved program,
no source/input file map, application stdin closed, stdout/stderr discarded and
no file/artifact/patch result. Other runtimes and network policies refuse until
separately implemented and qualified; Docker V1 approval is not Podman authority.

The image contains a small fixed bootstrap and the complete reviewed application
code/dependencies. It has only the canonical image PATH environment, no image
volumes/OnBuild, read-only root, nonroot UID/GID, no capabilities, no privilege
gain, private namespaces, bounded CPU/memory/PIDs and no host mounts/socket/home.
The profile fixes cwd and any scratch policy. The initial profile needs no
writable application filesystem or dependency/code download. Owner review must
cover the whole image and data-only environment names; loader/PATH/HOME/plugin
variables cannot be selected as application data. Tests or an agent-written
manifest never automatically establish that code is a trusted application.

An explicit owner build after manual patch review is outside the agent. No
original dotenv, vault, key, selected value or authority enters its build input.
The worker uses an already-local immutable image and owner-reviewed manifest
label; that label remains an owner association, not automatic build provenance.

## Approval and vault generation

A new canonical plan/signature domain binds at least:

- profile/protocol version and explicit Docker/offline execution policy;
- owner native root identity, authority public-key fingerprint and exact vault
  ciphertext/generation binding;
- exact trusted-worker profile/config/machine/boot/self binding;
- immutable image, reviewed manifest, fixed entry/argv and application profile;
- sorted portable unique selected data-key names, stdin/output/artifact policy;
- bounded expiry, random nonce and distinct one-use receipt domain.

A new root-bound opaque attempt is constructed only by verifying the signature
against the selected actual private root and resampling its generation. Neither
`approval.Verified` V1 nor `vault.Use` is relabelled as this capability. V1 Use
currently checks ticket freshness, loads a generation, selects names and writes
its receipt; the new path must additionally enforce the actual root/generation
binding at use. Rotation/recovery's fresh authorities invalidate new-generation
reuse, while retained old generations are not claimed globally revoked.

Reserve/consume the attempt durably once before starting a network/execution
attempt, without resolving vault values. A failed attempt remains spent and
requires new owner review. Sixteen concurrent attempts permit only one. After
admission, resolve only the approved names from the authenticated generation;
never send the unlock key, signer, archive, other values or source paths.

## End-to-end sequence

1. Owner prepares/imports/migrates normally and retains originals. The owner
   separately reviews/builds the application image and administrator provisions
   the distinct protected application-worker role with that image/manifest and
   approved owner public authority. Private state/config/binary/service custody
   reuses the qualified installer mechanics; enrollment remains explicit.
2. Native owner creates a private role-specific profile from administrator-pinned
   description/host key and an already-enrolled dedicated transport key. No
   server-observed trust, environment/config discovery or elevation is allowed.
3. Owner creates the new public plan, reviews its retained digest, and signs it
   through the existing owner-only channel with the new domain. The agent cannot
   approve via its display or inherit any signing/unlock/transport handle.
4. Execution verifies and consumes the root/generation-bound one-use attempt.
   Public Hello/plan/signature frames establish the exact role, worker binding,
   nonce, request hash, image/profile and deadline on one pinned SSH connection.
5. Before any owner unlock-key read or selected-value resolution, the worker
   validates the public approval/registered image and prepares a fresh guarded
   bootstrap container. Strict inspect/native custody and a fixed bootstrap
   readiness message establish a source-free admitted session. The actual
   application has not started and no project value has entered the worker.
6. Only that exact Ready can invoke the owner resolver once. It revalidates the
   original root/generation/receipt/deadline, authenticates the vault and selects
   the exact names. A distinct bounded selected-value frame travels only over
   this protected connection. It is not agent auth or public source input.
7. Worker rechecks the session and forwards selected values through the owned
   bootstrap stdin pipe. The frame is bounded/typed, exact-name, UTF-8 and
   NUL-free; CR/LF/Unicode are preserved. Values never enter argv, inherited host
   environment, image/build inputs, log output or persistent daemon Config.Env.
   No line-oriented env file or plaintext credential temp file is used.
8. The fixed in-image bootstrap closes intake after real EOF, gives the approved
   application only its selected environment plus fixed reviewed runtime values,
   and closes stdin/discards stdout+stderr and unrelated descriptors. It owns the
   child inside the private PID namespace and enforces the approved lifetime;
   namespace-init exit retires remaining descendants. No host program runs.
9. Success requires checked app completion, input/output/process joins, native
   retirement and exact owned cleanup. SSH result/EOF/Wait plus current local
   binding/attempt are checked before a fixed status-only owner footer. No
   application streams, Files, selected values, artifacts or patch are returned.
   Output/close failure still refuses and the attempt stays spent.

The application and reviewed runtime are trusted, so status/timing side channels
are not eliminated. Go memory clearing is best effort, not erasure attestation.
The bootstrap watchdog limits application lifetime if the owner disappears;
unknown create/start, supervisor/daemon loss and cleanup remain retained failures,
not successful resource retirement or automatic recovery. Active/crash recovery
has its separately qualified barrier requirements and is not granted here.

## Planned implementation seams

- `internal/applicationapproval/`: distinct canonical plan/signature/verified
  policy, strict bounds and cross-domain rejection.
- `internal/vault/application.go`: native root/generation-bound reservation,
  approval and one-time lazy selected resolution; no value-export CLI.
- `internal/guard/application*.go`: private prepared application session, reuse
  of strict Docker args/image/inspection/native primitives and known ownership;
  source-free Ready, stdin delivery, discarded output and normal exact cleanup.
  Existing agent/offline validators and public Work result APIs stay unchanged.
- `internal/trustedapplication/`: separate profile, key, protocol, client and
  fixed worker role. Reuse pinned SSH/native-file mechanics without coercing
  an agent profile or accepting agent request/credential types.
- `cmd/anv/trusted_application.go` plus narrow main/key-route registration:
  role-specific setup/plan/approve/run/internal-worker commands; old commands
  and all agent/saved-work grammars remain unchanged.
- `cmd/anv-application-bootstrap/`: minimal image-only typed stdin/environment
  supervisor. It has no vault resolver, agent/tool role or credential printing.
- Explicit application-role worker installer/templates and a runnable synthetic
  application example/native acceptance. Reuse account/SSH/service custody;
  separate names/config/keys and no automatic administrator approval or pull.

## First synthetic acceptance

Build the fixed public bootstrap/probe image before generating test values.
Generate a fresh private vault with selected multiline/Unicode synthetic data and
an unselected canary. A public per-test challenge lets the fixed probe compare
its actual environment without putting value bytes into image/argv/output.
Require a true selected-value positive and absent/wrong-value negative, exact
unselected/key/host-env absence, deliberate app output suppression, original
retention and actual normal cleanup. No model or funded provider is required.

Require wrong key/signature/root/generation/worker/image/argv/policy/expiry,
16-way replay, changed bundle/config/authority, unsupported runtime and malformed
or oversize/NUL frames to refuse. Invalid Ready must leave the unlock/resolver
callback untouched. Agent-role endpoints/types must reject every application
frame before secret resolution, and the application role must reject work/auth
frames. Native owner-file/ACL controls remain mandatory on each owner target.
Actual native Linux worker tests and actual native owner-to-worker tests are
required; mocks/cross-builds do not qualify macOS/Windows/WSL2 or the aggregate.
