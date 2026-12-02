# Podman4.9.3 stop/status source clarification

Read-only cached-source clarification for the synthetic administrator fixture. No product edits, daemon, network, privileges or runtime tests. The full call chain below corrects my initial incomplete message that considered only lower-level StopWithTimeout: the ABI HTTP caller subsequently performs Cleanup.

Normally acknowledged HTTP stop of the fixture's fixed no-restart, non-auto-remove sleeping container should leave **exited**, provided ordinary cleanup succeeds. Still require the actual inspect result; this is source prediction, not native qualification.

- `pkg/api/server/register_containers.go:1293–1325` registers Libpod stop through compat.StopContainer and documents the Libpod query as `timeout`.
- `pkg/api/handlers/compat/containers_stop.go:40–49` selects `timeout` for a Libpod request; `t` is used only for the Docker route. Therefore `/v4.9.3/libpod/containers/FULLCID/stop?t=0` does not select zero timeout. The test-only native route should use `?timeout=0`. Lines67–85 propagate the ABI/report errors before returning204.
- `pkg/domain/infra/abi/containers.go:270–304` calls StopWithTimeout/Stop, then **c.Cleanup(ctx)**, propagating cleanup errors. This is the step omitted from my initial lower-level-only answer.
- `libpod/container_api.go:230–263` implements StopWithTimeout; zero timeout selects immediate OCI stop. Internal stop sets stopping, waits for conmon/exit state and does not itself equate stopped with exited (`libpod/container_internal.go:1307–1435`).
- `libpod/container_internal.go:2449–2476` checkExitFile marks an exited task stopped and clears PID fields. `libpod/define/containerstate.go:23–30,58–63` distinguishes stopped (task exited) from exited (stopped and cleaned up).
- `libpod/container_api.go:797–864` Cleanup locks/syncs, refuses running/paused, handles restart policy, refuses active exec sessions, then calls cleanup. Internal cleanup calls cleanupRuntime (`libpod/container_internal.go:1988–2029`); cleanupRuntime deletes OCI state and converts stopped to exited at1153–1154. The fixed fixture has no restart policy, so a successful ordinary cleanup should reach exited.
- `libpod/container_inspect.go:125–143` renders the actual state string without normalizing stopped to exited; Running is true only for running and Paused separately tracks paused.
- Conmon is also configured with a fixed Podman container-cleanup exit command (`libpod/oci_conmon_common.go:1106–1114`; `pkg/specgenutil/util.go:264–316`). Natural exit may therefore eventually reach exited too, but a bare task exit itself first means stopped. This independent path does not replace checking actual fixture results.

The proposed fixture separation fits the API-only contract: close/join all owned sessions/data handles first, explicitly log the administrator stop control separately from the GET-only observer trace, require its actual error-free204, then qualify the real exited inspect. If a stopped/transient/error response occurs, retain it as a failure/Unknown instead of widening or relabelling production semantics. Keep provider_order_qualified=false. The later deterministic initial204→administrator acknowledged exact remove→actual inspect404 is a valid mixed-sequence Unknown control; existing ACK flags must suppress a second DELETE. No production stop enum, fallback or cleanup authority is created.

A separate test-only short-duration own container can demonstrate natural task exit without host PID signals or changing production sleep3600 policy. Its different command cannot qualify Present for the unchanged strict production profile; it is either a separately labelled raw-schema control or a policy-refusal control. No alternative is required if the normal HTTP stop+cleanup yields the actual exited tuple as predicted.

## Exact cached source hashes

| Cached Podman4.9.3 file | SHA-256 |
| --- | --- |
| `pkg/api/server/register_containers.go` | `303ee44306a326b46d9af6acf606efc5ed34671b71a38da34ef526ed48e78251` |
| `pkg/api/handlers/compat/containers_stop.go` | `f80b574c2b3a2c20d6c47cb928a3c876a3e7ce16477d74dca63e7b84c918be02` |
| `pkg/domain/infra/abi/containers.go` | `2a7dd8790612b79d40e611766ee65998b4cc74d3db2a8ca56666ce9780e45a39` |
| `libpod/container_api.go` | `148ace343f61bad110c24906cb590a0a64888c28856b3005981a68d9e4172a8b` |
| `libpod/container_internal.go` | `1cb63a82bc0f6b39a5abf4130656605f9604b95d87b61314370d7f75e7390de0` |
| `libpod/container_inspect.go` | `344c0970742bb4285cfe8052b9173b05ef262d516d42759ce53211b8d3e39e24` |
| `libpod/define/containerstate.go` | `0e59aed55d4a48a5cfc801d6e88e1909eed066c411c2e2876ca6e042fc2e58fa` |
| `libpod/oci_conmon_common.go` | `7f8eb731cda172c57b6ddefbe6e359a8beb26733d0cf61c11278a4147e27b94b` |
| `pkg/specgenutil/util.go` | `93e849a9db90e6439ab6aa72c0ff3d80fdbacbea0e6b8bacbc715f9dfaa83dfa` |
