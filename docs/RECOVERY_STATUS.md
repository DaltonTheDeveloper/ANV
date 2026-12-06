# Recovery implementation and native prerequisites

Full active/cancellation/crash recovery remains unfinished. Existing finite
normal cleanup, scoped Podman paths and vault recovery do not imply general
recovery after daemon loss. Unknown operations retain state; do not adopt
resources, replay operations or infer action authority from JSON observations.

The new read-only process witness is one prerequisite, not a recovery command.
It compares the original boot epoch, PID namespace, unique PIDFS mount/device,
full process inode and original TGID before exposing only poll and checked close.
Its single versioned primary mode has no file-handle, PID/birth-time or procfs
fallback. Missing or mismatched objects refuse. It cannot execute, signal,
read workspace data, recover Work custody, supply a result or authorize cleanup.

The trusted native kernel must retain the source-reviewed Linux v6.14 PIDFS
incarnation and whole-thread-group polling semantics. A release/features check
is compatibility evidence, not independent proof of vendor kernel source or
nonreuse semantics. The native receipt deliberately records
`kernel_source_nonreuse_qualified=false` and `cleanup_authority=false`.

The provider-free native control requires root on Linux AMD64 or ARM64,
compatible PIDFS/STATX_MNT_ID_UNIQUE support, genuine procfs and a trusted
`/usr/bin/cc` with pthread. It compiles only a fixed source-free trusted fixture.
It checks a live remaining thread after leader exit, thread-descriptor refusal,
original-identity mismatch refusals, sibling/nonparent reopening, ECHILD without
a reaping claim, and original whole-group retirement. It makes no guest image,
provider/model, container or recovery action.

After the reviewed source is committed, run each architecture explicitly:

```sh
gh workflow run reviewed-workspace.yml --repo DaltonTheDeveloper/ANV \
  --ref feat/anv-v0.1-verification \
  -f run_recovery_process_only=true -f worker_architecture=amd64
```

Use `arm64` for the matching native runner. A real PASS and the fixed witness
marker are required; SKIP or unsupported-kernel refusal is not qualification.
The existing dispatchable workflow calls the new source-matched reusable
workflow from this branch. This avoids requiring a new workflow registration
or a merge to the default branch. Worker-installer-only and Node-cache-only
selections retain precedence; this mode binds no provider secret.
For a trusted local native-root fixture, build the source-matched test binary
and run the same explicit test under the closed environment in that workflow.
No account, test credential, Docker image or VM is needed for this prerequisite.

The daemon late-operation retirement barrier is separate and still required.
Docker command ACK, API absence, client death and ordinary delete ACK are not
that barrier. Genuine original runtime/init/shim lifecycle and deterministic
delayed/late exec controls need qualification before a destructive adapter.
The full cross-platform/VM/WSL2 recovery gates remain pending.

The first native AMD64/ARM64 runs reached the identity checks but failed a fixture assertion requiring an exited group leader THREAD descriptor to become ready while another thread lived. Pinned newer Linux semantics deliberately delay that leader notification. The corrected trusted fixture uses a separately held nonleader thread for the real THREAD-ready positive, while preserving leader-Z/process-live, original incarnation, nonparent and full-group retirement checks. Production code, kernel profile and budgets are unchanged. Both failed runs remain failed; fresh native results are required. [Correction and exact limits](../harness/evidence/213-process-fixture-correction.md).
