# Early design review: per-request provider journal gates

Baseline `52848bc60d9970a1ada3f6286710c9822b73c557` (checkpoint for verified source5a7e45e), initially clean. Bounded read-only design/call-graph review. Existing provider gates080, model/store/binding, lifecycle, finite exec/archive, observation/session helpers and relevant fixture paths were read. Relevant cached Podman4.9.3 exec functions were inspected. No implementation, shared edits, delegation, tests, daemon, network or privileged execution. Cached source is not native runtime proof. Existing deletion/barrier findings in080 remain unresolved contracts; this report does not re-certify the earlier components.

The proposed limited forward-operation integration is viable if it stays separate from deletion/recovery/Work admission and implements the boundaries below. Merely wrapping existing create(), transition() or execFinite() cannot satisfy durable per-request ordering.

## Concrete current integration gaps

- Lifecycle create() submits volume-create and container-create POSTs within one helper. Its in-memory receipt flags can advance before later policy checks; they are not durable ACKs.
- transition() sends start/pause/unpause and returns a204 result without subsequently requiring the corresponding original running/frozen native custody. Fresh postconditions must be inside the journaled operation.
- execFinite() sends exec-create, validates the returned session by inspect, sends a distinct upgraded POST exec/ID/start, joins finite IO, polls terminal inspect, then checks ownership/native custody. A single legacy exec-begin/ack pair cannot represent both mutating requests.
- The current acceptance defer calls remove() whenever resource-attempt flags remain. removeContainer() has no journal poison/provider-mode guard and can issue a DELETE despite an unresolved exec flag. Those are existing non-journaled fixture/helper behaviors, not findings that a journaled implementation already bypasses its gates. They must not be inherited by the new session.

## Minimum format/model extension

The root's proposed `provider-gates-begin` event immediately after fresh intent is an appropriate explicit opt-in marker. It occupies exactly one record, only at sequence1/intent with no resources/pending action. Recovered writers must never append it. Track provider mode independently of parent/retirement presence. Old parent-only and retrospective start-ack-native histories remain metadata, permanently ineligible for provider ordering. The marker itself is also an ordering claim, not proof of real calls or a cryptographic receipt; exact actual fixture traces must qualify its producer. Do not upgrade/rewrite old histories or infer the marker from later native proof.

Preserve existing event encodings byte-for-byte. Add the omitted-empty `execution_id` string only for provider-mode exec-create-ack, requiring a canonical full native exec ID and implicit binding to the already acknowledged CID/current immutable session. Reject the field on all other events and reject explicit-null/empty-present/noncanonical encodings through canonical roundtrip. Retain the active exec ID in model state until terminal ACK; start must consume that exact ID without a caller replacement or name lookup. One active operation/session is allowed. Do not serialize argv, stdin/output, env/auth, command fingerprints, raw provider JSON, errors or native process handles.

Provider mode rejects legacy exec-begin/exec-ack, parent-only start-ack, and **every remove/absence/done event** in this phase. Legacy parsing/metadata transitions remain readable under legacy mode without granting action authority. Native-start ACK remains required for the provider mode. A loaded valid provider history remains read-only/unsupported for action; it cannot allocate, exec, resume, append ACKs or run current remove(). A marker plus native locator does not satisfy the missing action barrier.

The following is the minimum forward state protocol (event spelling may follow the root's proposal):

| Durable prefix | One allowed explicit provider request | Durable completion required before any next request |
| --- | --- | --- |
| intent, provider-gates-begin, volume-start | Fixed volume-create POST | volume-ack only after error-free request-bound receipt, exact independently derived API schema and binding. This is API allocation knowledge, not pre-first-mount native Parent authority. |
| volume-ack, container-start | Fixed container-create POST | container-ack with full returned CID only after201, valid warnings/receipt, created static policy, exact volume/ownership and binding. Candidate/error never promotes. |
| container-ack, start-begin | Exact known-CID start POST | start-ack-native only after error-free204, original strict running measurement, original captured retirement locator and native Parent, all bound to the same service/boot/profile/image/TX/CID. Persist the exact capture; no later recapture upgrade. |
| running, exec-create-begin | Fixed exec-create POST against known CID | exec-create-ack with full exec ID after201 and exact created exec inspect binding ID/CID/argv/input flags/policy; original running session and binding remain current. |
| acknowledged created exec, exec-start-begin | Exact acknowledged exec-ID upgraded start POST | exec-terminal-ack only after fully qualified finite stream/IO, exact terminal inspect and fresh original custody/binding. No ACK at101. |
| running, pause-begin | Exact known-CID pause POST | pause-ack only after204 and original native frozen measurement/custody. |
| paused, unpause-begin | Exact known-CID unpause POST | unpause-ack only after204 and original native running measurement/custody. |

An unmatched begin is unresolved. No retry, operation adoption, substituted resource, synthesized success, unpause/freeze/stop fallback or recovery resume follows. Missing first-live custody, volume-only ACK, container-only ACK and candidate-only outcomes stay unsupported. An exec-create ACK with no start is known metadata but cannot be resumed by a reopened writer. An unknown exec-start may already have executed or spawned processes and remains blocked even if the client is closed.

## Submission, ACK and refusal contract

A single serialized owner/session must retain the explicit API, fresh journal, independent binding and original native session. Validate inputs and preconditions without a provider mutation, reserve the whole next operation, publish begin through exclusive create/full write/private/native checks/file sync/close/directory sync/full-prefix replay, then recheck binding/current custody before any request bytes can be submitted. If that post-publication check fails, retain the pending prefix and close the forward session. Never append a begin retrospectively after submitting a request.

For upgraded exec, `exec-start-begin` must be fully durable **before req.Write(conn)** can send any HTTP upgrade bytes. Connection authentication/setup alone is not exec submission. A101 validates transport schema, not successful execution or server completion. Cached ExecStartHandler can only log errors after hijack; the HTTP start path can save started state, release its container lock while attached, and perform exit/bundle bookkeeping after streaming. Therefore full bounded framing/EOF, successful joined stdin pump/half-close, exact terminal ExecInspect (ID/CID/config, !Running, CanRemove, PID0, canonical exit code) and original retained native/session/binding checks must all precede terminal ACK. Terminal inspect/frame completion does not prove a no-descendant/late-handler barrier.

An exec-terminal ACK can mean a valid known terminal result, including a nonzero code; it must not mean patch approval or agent success. Preserve the reviewed distinction between policy-accepted0–124 and refused125–255. Recording a terminal125/127 fact is not permission to continue a refused workflow. On ACK publication failure, do not expose terminal/success/export eligibility from an already assembled result. Clear or withhold usable result fields and retain the failure. Do not clear execBlocked or permit a replacement command until the durable terminal record and all postchecks succeed.

Retain one original kernel/session custody across execution, pause/unpause and frozen export; do not silently reacquire a new live identity after a failed/closed session. Archive GETs are not new explicit mutation requests, but must refuse if journal/session/pending/custody gates fail and must withhold export on post-read invalidation. Close any own candidate/data descriptors on all failures.

Centralize a permanent failed/poisoned gate on **every** new-session mutation path, read/export success path and deferred provider action. Check journal current/custody as well as flags. A provider-mode session may not fall back to legacy remove because a journal pointer was closed/nil or an acknowledged flag remains true. Mode is an immutable session property. Even a healthy provider-mode session submits no DELETE/completion this phase. Preserve old Docker and non-provider baseline behavior separately; do not globally reinterpret their authority.

On failure: cancel owned operations, close owned request/stream connections, join pumps/watchers, release all candidate/data/session handles, retain partial/pending records and release local metadata/lease custody in a controlled order. Closing the connection or releasing the transaction lease does not join a daemon handler, kill a container or prove quiescence. Provider-internal automatic bookkeeping cannot be suppressed by this client; the promise is **no additional controller-initiated cleanup request**, including background-context/deferred remove. No destructor may prune, restart/adopt service, remove a volume, signal a host PID or secretly call the legacy lifecycle. In a synthetic fixture any separately authorized administrator teardown must be distinct from the producer trace and must not turn an unknown producer result into completion or demonstrate unimplemented cleanup authority.

Keep the current failed-sync/durable-poison limitation. The original writer never promotes after a failed publication, but complete canonical bytes can survive even if sync/return failed and poison could not be persisted. A recovered chain is not proof that a request was dispatched or ACK returned successfully. Reopening always blocks forward action; API snapshots, loaded locator and marker do not close that uncertainty.

## Bounds and budget

Reserve four records for a complete exec-create-begin/ack plus exec-start-begin/terminal-ack **at exec-create-begin**, while retaining the five existing future-cleanup slots. Generic suffix-based two-record accounting is insufficient: it could allocate an exec session then lack room to begin its execution. Recompute tests for the extra marker and repeated exec/pause cycles. The reserved cleanup slots remain unusable by provider mode until their barrier/protocol is independently qualified. No hidden extra ACK/sidecar may exceed128 records. Keep4 KiB ordinary records,20 KiB native ACK and16 KiB nested locator caps; omitted fields preserve old canonical bytes and old readers reject unsupported new kinds/fields.

## Required verification boundaries

- Offline exact trace/fault tests for every explicit POST, proving successful durable begin precedes actual request submission and successful ACK follows all required facts. Inject open/short-write/write/sync/close/directory/full-prefix/current-custody failures at both begin and ACK. No request at a failed begin; no next request, usable result, export, remove/deferred cleanup at a failed ACK. Include later getters/current checks that poison after earlier successful ACKs. Force foreign/invalid/malformed/status/transport/postidentity failures; candidates never become ACKs.
- Model/golden tests: exact legacy bytes remain unchanged; marker only immediately after intent, recovered marker refusal, no provider adoption from retrospective native histories, legacy operations and all delete/absence/done events refused in provider mode, execution-ID field kind/type/null/duplicate/canonical/CID binding, no exec-start without create ACK, repeat/overlapping/foreign active exec refusal, wrong pending operation, native start exact capture copy, budget four-event edge and retained five slots.
- Actual controlled rootful Linux amd64/arm64 producer trace using one real journal/TX/CID/volume, not a separate retrospective metadata prefix. Exercise actual separate volume/container creation, start/native receipt, exec-create, upgraded exec-start, terminal command0/1/124 plus refused125/127, pause/unpause and frozen selected export under retained original custody. Pin request/event order, independent receipts/native checks and exact record bytes/hashes. An operator-controlled test teardown stays separately labelled; no provider cleanup/completion claim.
- Own-process SIGKILL boundaries on each operation: before/after durable begin, after dispatch/server reply before ACK, during ACK write/sync/revalidation, and after ACK return. Reacquire the released lease in a separate process and prove preserved exact prefix plus zero forward/mutation/cleanup calls on reopen. All six native metadata jobs test new model/publication/process-death cases with synthetic bindings; only real Linux service tests qualify producer HTTP ordering.
- Actual delayed/error/partial-reply volume/container allocation must remain unknown even after a premature404; no second create/adoption/cleanup. Actual exec-create lost reply, stream101 followed by malformed/truncated frames or connection loss, a long-lived exec and spawned child, and post-reply native/custody failure must block replacements/export and submit no new provider cleanup. Observe only the fixture's own resources. Do not claim no live descendants or late-action exclusion from these forward-ordering tests; that remains080's barrier phase.
- Actual pause/unpause lost reply and ACK-storage failure: record the pending prefix and any observed running/frozen state separately, close local handles, and never issue compensating unpause/pause/stop/delete. Native publication faults/crash controls need exact trace evidence; mocked ordering alone is not actual service qualification.

This phase may qualify ordered forward requests and conservative refusal only. Exact known-CID deletion, native/action barriers, cleanup convergence, Work recovery and public Work/source/auth remain unimplemented. Full VM/WSL2/PTY/network/online/package and all80 complete-scope gates remain mandatory.

## Exact source hashes

Repository hashes are Git blobs at the baseline, preserving scope despite subsequent concurrent edits.

| Repository file | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `docs/design/PODMAN_V2_PROVIDER_GATES.md` | `a0aff9e411fc72b49b256bec459b803f551afb9003d4f4a7bd12db0b43150d6d` |
| `docs/design/PODMAN_V2_JOURNAL.md` | `bfc71195937adf1134613875543188d16a4e722c2f733250472518506d165631` |
| `docs/design/PODMAN_V2_FORMAT.md` | `6e77de6d4a37b35efbb40d4a2e307bf51409ce53a9202ad579c0e3d6de2c70ac` |
| `harness/evidence/080-early-v2-provider-recovery-review.md` | `4fad65b68911e4faa42a02c3ac75223669b7d3e16e29ad69e5564b09b9fba483` |
| `internal/guard/podman_journal_model.go` | `75ed36eff36653fb383183ff681492cfc3d7392270f70385973a249db6c5f477` |
| `internal/guard/podman_journal_store.go` | `8e7105e0991fb8c54d3f4b64c7f9e8683f7bb8d19ab9bc1a504cff30ce50ce54` |
| `internal/guard/podman_journal_binding.go` | `fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa` |
| `internal/guard/podman_operations.go` | `8fcf387a45907f94c31942139050ab2e671233203d90cbeaed461d6c3c5c4d95` |
| `internal/guard/podman_exec.go` | `029d36fc3832607c80a870eb34de5d04f3f40fd2244bcec209a1a5f4d1ed0800` |
| `internal/guard/podman_archive.go` | `a171711e29c69ab638823fb96acc91a925a33e1d880e750e0c6e25f909139084` |
| `internal/guard/podman_observation.go` | `43258d5be929df651a399ae1b174acb76820669bbcb12bcd5412d0e302e24e83` |
| `internal/guard/kernel.go` | `aae3a97ae1bdfb93575c510f179dd7113dc8cdb217acc7f8a8c1d44a5a4533c1` |
| `internal/guard/kernel_session.go` | `72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5` |
| `internal/guard/podman_operations_acceptance_test.go` | `2bda61a692b3131174364a7b8a9ca70e5c25057669f8bbda61cd95caab9bfa04` |
| `internal/guard/podman_journal_acceptance_test.go` | `398f7e6cda1ecc9c953a61621ec68022cbb8d90d086f33ede8258d0495bdb011` |

Cached upstream (relevant functions only):

| Podman4.9.3 file | SHA-256 |
| --- | --- |
| `pkg/api/handlers/compat/exec.go` | `8df13ca5c9661a891ff564be0474ceecba76116bcbc748b8371aae09e64cb16a` |
| `libpod/container_exec.go` | `8abc266e7978101c97d5042a59598173a44c4ec99e6dc73444f5c75b173d3fe7` |
| `libpod/oci_conmon_exec_common.go` | `c21ee2339bfd5c60f1685995e60ca773c1312b8fcf81710e2ae72e6094508ccd` |
