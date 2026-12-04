# Early design review: exact API observations

Baseline `0860ba565629aa7d10f02cfe793b262ca804024c`; repository initially clean. This is a bounded read-only design review of the proposed exact-CID/derived-volume API observation increment. Existing transport, lifecycle, profile validators, binding, mandatory goal/gates and two saved synthetic-fixture evidence objects were inspected, together with cached upstream Podman4.9.3 source. No implementation, shared-file changes, network, daemon, privileged command or runtime test was performed. Cached source explains intended protocol behavior, not installed-runtime attestation. Some large historical output was truncated; no exhaustive historical evidence review is claimed.

No confirmed blocker was found for API-only snapshots under the constraints below. The existing generic lifecycle exists handling checks only numeric response404; the new stricter interpretation must be closed to the new observation operations and must not silently reinterpret old lifecycle semantics. This review does not authorize provider mutations, journal ordering, recovery, Work admission or cleanup.

## Protocol and result requirements

- Keep Unknown as zero and return it on every malformed request, transport/status/body/content-type/identity/binding/deadline failure. Discard partial inspect data on Unknown. Only explicit successful paths produce Present or Absent; an error or a non-Absent value must never imply Present. A typed inspect snapshot may accompany Present, but its fields remain API declarations rather than native process/parent/cgroup custody.
- Independently validate the supplied current binding and full canonical CID before requests. Derive the exact generated container/volume names, mountpoint and trusted runtime path from that binding plus the explicitly selected protected provision. Compare the fresh binding before and after the entire observation. Serialized or returned metadata must never select an endpoint/profile/runtime or substitute its own image/transaction/CID. Do not add public arbitrary-CID probing, listing, partial IDs, generated-name adoption, retries or fallback.
- Introduce closed read-only GET operation variants: full-CID exists and inspect, and only the independently derived work-volume exists and inspect. Preserve fixed routes/API version, authenticated same-request socket, no proxy/redirect/ambient endpoint, no request body, bounded header/body bytes and deadline. Check Content-Encoding across all received values and refuse any encoding. No daemon stderr or CLI output is an API schema.
- A qualified initial exists404 can produce API Absent only after the final independent binding check. Require HTTP404 plus a valid single JSON object with exact numeric response404, the exact route-specific cause (`no such container` or `no such volume`), and a bounded nonblank string message. Reject duplicate/escaped-equivalent keys, wrong types, null/missing fields, trailing JSON/data, malformed/oversize/deep JSON and unrelated 404 causes. The message is not an identity token: upstream exists errors may contain no target ID at all. Do not require an ID echo or use substring matching. Do not print untrusted raw message/body as evidence.
- For Present require initial204, strict200 inspect with exact independently expected identity/policy and supported state, final204, and the final binding check. Initial204 followed by inspect404, any inspect failure, or final404/failure is Unknown, even when a plausible disappearance occurred. Never convert that mixed sequence into Absent. All other statuses, including route404 with an unrelated/default error body, remain Unknown.
- Enforce JSON content type on body-bearing new200/404 responses, based on actual pinned-schema proof. Do not require JSON content type on204: cached WriteResponse returns immediately with no body/type for204. Require no204 payload and avoid accepting ambiguous multiple Content-Type values. Keep the existing 16 KiB headers/64 KiB body limits and per-request bound; explicitly bound the whole multi-request observation via context as well. Timeouts/refusals remain Unknown.

## Native source facts and snapshot limitations

Cached `libpod.ContainerExists` calls ABI ContainerExists with External=false by default. ABI uses Libpod LookupContainer, consulting external storage only when explicitly requested; no external query is proposed. Volume exists calls HasVolume. `utils.Error` emits the ErrorModel fields cause/message/response; `WriteJSON` uses application/json. The route-specific native causes are defined exactly as above. Raw container inspect returns one object, not a CLI array, and uses LookupContainer then Inspect(size=false). Volume inspect similarly returns one object. Its wrapper may classify errors differently from exists; an inspect error must not override the mixed-sequence Unknown rule. Native Inspect acquires its own lock and syncs internal state, so read-only here means no explicit mutation endpoint; it does not promise that the daemon performs no internal metadata synchronization.

Exists/inspect/exists does not lock the resource across requests or prove unchanged state, and two positive endpoints need not have the same state. Present means the validated inspect snapshot occurred between positive exists checks. API absence means the exact Libpod lookup was absent at its observation, not external-storage absence, task retirement, no pending handler, mount retirement or memory erasure. A derived named volume can be removed/recreated between requests; matching name/label/options/mountpoint cannot prove original volume generation. Native Parent custody and the original durable locator remain separately necessary. No number of these observations establishes the missing no-further-action barrier or permits DELETE on Absent or retry after an earlier unknown DELETE.

## Static policy and state-neutral validation

Extract only common static policy from the created validator; preserve the old created wrapper's exact accepted/refused behavior with differential regressions. The new validator must require the expected full ID, normalized immutable image format, generated Name, pinned runtime, fixed sleeping command and argv, user/workdir/hostname, exact clean Env, no capabilities/new privileges, resource limits, namespace modes, no privileged/root-write/ports/devices/host bind, no restart/health behavior, and the sole exact derived workspace volume. Keep nil/list/number/false-field requirements strict instead of allowing absent zero defaults. Do not allow a broad state-neutral path to skip static policy because a container is stopped. API declarations do not replace live kernel checks.

Use explicit supported status/boolean/PID tuples, not `!Running` as a stopped predicate. Upstream maps configured to `created`, initialized to `initialized`, and has distinct `running`, `paused`, `stopped`, `exited`, `removing`, `stopping`, unknown and bad-state strings. Its Running field is true only for running; Paused is separately true only for paused. Therefore paused plus Running=false is expected. Require appropriately typed canonical PID values and consistent Running/Paused/Restarting/Dead fields for each advertised state; a PID from this snapshot is not native identity or a signal target. Unqualified initialized/stopped/removing/stopping/error layouts may remain Unknown. Establish actual tuple/capability/timestamp conventions on both Linux architectures before accepting them; do not copy Docker assumptions or infer stopped/exited equivalence from source naming.

The 087 archived objects inspected in this review expose created inspect snapshots (and separate kernel/retirement facts), not a complete raw API-state matrix. Their successful runtime phases do not independently qualify newly accepted full running/paused/exited API response schemas. Actual current fixtures must collect those exact responses. Synthesizing a running response by editing a created fixture is useful parser coverage only.

## Required fixture matrix

1. Offline wire/parser tests: every closed route/method/target and rejection of names/partial IDs/path/query injection; no POST/DELETE; exact200/204/404 and malformed/wrong-status/error-object/content-type/encoding/header/body/depth/duplicate/type cases. Exercise valid native absent JSON separately from unknown-route404 and a matching numeric404 with a wrong cause. Test binding changes at every request/postcheck and canceled/deadline/partial body errors. If a local memory transport is used, do not call it native service proof.
2. Sequence tests: 204→valid inspect→204 is Present; qualified initial404 plus unchanged binding is API Absent; 204→404, inspect-policy failure, final404 and all transport/current errors are Unknown with no leaked Present snapshot. Change state between endpoint responses and document that the returned snapshot is the inspect state, not a stable-current-state assertion. Named-volume replace/recreate is a provenance limitation to test, not an API-only generation guarantee.
3. Static-policy regressions: mutate each required ownership/policy field, Name/CID/image/label/sole mount, env, caps, type/presence/nullness/number encodings, runtime, command/argv, resources, restart/health and unknown state; all refuse. Compare old created wrapper before/after extraction on existing discovery and workspace fixtures plus negative controls. Running-state permission must not weaken old create admission.
4. Actual controlled rootful Podman4.9.3 Linux amd64 and arm64: authenticated exact full-CID and derived-volume absent responses before allocation; exact Present observations after normal acknowledged create, while running and paused, after normal unpause, and after a deliberately normally exited synthetic container if exited is advertised; exact qualified Absent after existing error-free acknowledged removal. Collect bounded status/header/schema/identity summaries and pin the raw synthetic responses/hashes needed for replay. Use the fixture's own resources, retain current parent/locator separation and existing checked cleanup. Unsupported transient states must fail closed and remain explicitly unsupported until actual qualification.
5. Actual negative/race controls within that fixture: a wrong independently expected binding/image/CID/transaction/volume schema refuses; preexisting wrong-label same-derived-name resource refuses without adoption; a controlled disappearance between the new reads yields Unknown; no mutation/list/retry route is issued by the new wrapper. Independent source/network tracing or injected request recorder may establish the closed route sequence, without claiming global absence of daemon internal effects. Every native fixture must retain exact cleanup evidence and no journal/provider-order claim.

All 80 complete-scope gates remain pending. These API-only reads do not upgrade legacy/no-first-custody histories or qualify provider journal/actions, barrier, VM/WSL2, PTY, online agents or full cross-platform completion.

## Exact baseline hashes

Repository hashes are Git-blob hashes at the baseline, unaffected by later concurrent edits.

| File | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `PLANS.md` | `d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e` |
| `HANDOFF.md` | `48cd18ecf763672a3e775a3107423026953b7aeefbbb361c7c49d53345dc2f18` |
| `docs/control/FINAL_REPORT.md` | `7c47cefc747f82fac7552b497d1484212d70b2ca18dd8398c4407ccd8bebe1cd` |
| `RELEASE_GATE.json` | `ca04db8a410636313a21a72e2d57bb86aec55df0453d7f0c74a982ee0578392e` |
| `harness/COMPLETION_CONTRACT.json` | `4c421c1b82c4b292f5503c39814afcafcc53c6d261cf562705e6a0cecb037a91` |
| `docs/COMPLETION.md` | `74a020da014f11094de6835c02409ab8ff2b1bcce6b1967f5c3a67c857f1c856` |
| `docs/design/PODMAN_V2_PROVIDER_GATES.md` | `a0aff9e411fc72b49b256bec459b803f551afb9003d4f4a7bd12db0b43150d6d` |
| `internal/guard/podman_operations.go` | `05b335bddb8cd154ec958ba5143ff0d1a7cab9c5d1c61cfedc54fe7002be340d` |
| `internal/guard/podman_api.go` | `acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b` |
| `internal/guard/podman_profile.go` | `3adb419ffbe7df8f9e9bf30919e52a1943937260b338ce2f7f9841024bb5d7c9` |
| `internal/guard/podman_journal_binding.go` | `fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa` |
| `harness/evidence/087-native-start-service-amd64-push-actual.json` | `19207dc5574cc2f4ace1f15a9ffaa9d472fc3c17ca010ee8552b198da35141ce` |
| `harness/evidence/087-native-start-service-arm64-push-actual.json` | `cc4e952a80f12c39acd728f853d52d71cbc3426eff45d63d0b69298871c110a6` |

Cached Podman4.9.3 source (read relevant functions only, not whole-package review):

| File | SHA-256 |
| --- | --- |
| `pkg/api/handlers/libpod/containers.go` | `c42c5f31fd48b2b18f03bdba325dd68a9cb4f5953eb65416e0daddda02345b04` |
| `pkg/api/handlers/libpod/volumes.go` | `a662a6ed6609803105bc1958f329cccc8c9d51af1b29994472bed9b627d41709` |
| `pkg/api/handlers/utils/errors.go` | `0306da036a1c21051653a61614adeb3b53066a7df3d9d86540cae5bd060f3472` |
| `pkg/api/handlers/utils/handler.go` | `5eb5bc5a8cf481a0177540ca769c09938585a4a3b1004349d04de0789a4dca85` |
| `pkg/api/server/register_containers.go` | `303ee44306a326b46d9af6acf606efc5ed34671b71a38da34ef526ed48e78251` |
| `pkg/api/server/register_volumes.go` | `5aae9c8141ae804abde04811f0d57ae8a67ea646f768e2d04e4519998cfd826e` |
| `pkg/domain/infra/abi/containers.go` | `2a7dd8790612b79d40e611766ee65998b4cc74d3db2a8ca56666ce9780e45a39` |
| `pkg/domain/infra/abi/volumes.go` | `787c69f44dba1f3cb833e2cef05bf49484798b19e1979c8598e6acb3f162691c` |
| `pkg/errorhandling/errorhandling.go` | `f95a3aa9e5b3ad6d5b13fd8ddf63bbc535f1274754d30a673799b89fdb20d54f` |
| `libpod/define/errors.go` | `0248ceccf6467b1699f99288f4694b115b65414f25d547d197bfef90132af554` |
| `libpod/define/containerstate.go` | `0e59aed55d4a48a5cfc801d6e88e1909eed066c411c2e2876ca6e042fc2e58fa` |
| `libpod/container_inspect.go` | `344c0970742bb4285cfe8052b9173b05ef262d516d42759ce53211b8d3e39e24` |
