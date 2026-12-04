# Phase 200 finite SSH closed failure diagnostic

Source-first diagnosis found diagnostic information loss, not an exclusive native cause: the finite client previously replaced its sampled predicate whenever SSH stderr was observed, while the worker folded its source-free guard refusal into the generic remote error. The already-downloaded artifact was not reopened. The public probe stderr length is not an SSH-transport stderr length.

The frozen 15-file slice adds a single canonical `ANV_REMOTE_WORKER_FAILURE` record with fixed kind, worker stage, guard phase and guard detail, at most 512 bytes. Only the exact fixed `remote-worker /etc/anv/remote-worker.json` failure emits it, before the unchanged generic refusal line in one write. Existing closed guard-code functions sanitize the snapshot; the discarded guard cause does not regain `Error`/`Unwrap` membership. Worker stdout, success frames, guard/context/current predicates, short-circuit call order, budgets, fixed paths, ownership, resource actions and cleanup authority remain unchanged.

The unchanged SSH sink still closes the owned connection and rejects every nonempty stderr write. The observer runs after rejection and considers only a complete canonical record in the first nonempty chunk, with a 512-byte inspection bound. Partial, duplicate-key, unknown-field/code and noncanonical records remain unavailable. There is no raw accumulation, capture, display, acceptance or suppression. A zero-length write now records no stderr observation, matching the original sink predicate; this is not asserted to explain the native failure.

`AgentFailureStage` preserves the legacy `ssh-extended-stderr` value. Separate original-client-predicate and stderr-seen facts preserve both observations without a first-cause claim. Optional worker facts reach the already-existing failed readiness probe and exact closed Python receipt validation. The existing parent launcher reuses that validator and exact byte-length/SHA binding without modification. Worker facts remain untrusted observations and grant no result, cleanup, recovery, credential or full-product authority. The intentional callback-stop readiness success protocol is unchanged.

Validation:
- Focused `go test -mod=readonly -race` across guard, remotework, ready probe and command packages passed (1.079s / 1.181s / 1.029s / 1.043s), covering closed codes/error membership, malformed/partial/private records, immediate nonempty stderr close/rejection, zero-length behavior, original versus legacy client stage, synthetic SSH zero callback/request delivery, and exact-command CLI rendering.
- After the final bounded-inspection correction, the changed remotework diagnostic subset passed race again in 1.298s. This repeated only the changed slice.
- `go vet -mod=readonly` for remotework, ready probe and command packages passed.
- Darwin ARM64 and Windows AMD64 command test binaries crosscompiled successfully using `-run '^$' -exec /bin/true`; no target native tests ran.
- Existing Python owner-launcher controls plus the new worker-observation control passed: 10 tests, 0.125s. The final added control passed separately in 0.004s after restoring the historical test's own negative assertions to their original method. Initial invocation without `PYTHONPATH=harness` failed module import; the corrected invocation supplied that existing test import path.
- The existing mandatory isolated-root online protocol fixture now checks source-free-capability closed codes, unchanged generic/error membership (including absence of guard.Err), exact two identity calls, no Ready/result output and no project/auth consumption on capability refusal. It compiled locally but was not executed because this workspace is unprivileged. Its existing CI invocation remains mandatory.
- All changed source is covered by existing `cmd`/`internal` or explicit Python source closure and test registration. No workflow or completion-contract edits were required.

Limits: no native root/backend/SSH-provider/model/target-OS execution occurred locally. Synthetic SSH controls exercise actual local SSH transport with a controlled peer, not the native guarded worker. A complete worker record is best-effort: SSH chunking can leave it unavailable, and all stderr remains fatal. A remote record cannot establish an exclusive causal history or authorize a result. Fresh native evidence is required to identify the intermittent predicate.

Independent review requested from security_review against the frozen manifest below. No commit or push by this agent.

Manifest: `/workspace/scratch/anv200-finite-ssh-diagnostic-hashes.json`
Manifest SHA256: `4daf5a5dacddf1f0722630a19d2ee8fea666e54afb5e81ba295555310af753e7`
