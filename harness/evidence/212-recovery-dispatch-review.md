# Recovery dispatch-routing correction review

Verdict: no confirmed blocker in the three-file routing/documentation correction. This is source/control review, not evidence that GitHub accepted a dispatch or that native recovery prerequisites passed.

The existing registered reviewed-workspace caller gains a boolean `run_recovery_process_only` input, optional and false by default. In this mode the worker-installer-only selector wins, then Node-cache-only, then recovery. Policy, real-agent/credential, reviewed and remote-Docker jobs are ineligible. Existing modes with the flag false retain equivalent conditions, and all existing job bodies are structurally unchanged. The extra worker_architecture description does not alter its amd64/arm64 choice/default.

The recovery caller uses `./.github/workflows/recovery-process-native.yml` without a ref, binding the reusable workflow to the caller commit. It passes only explicit architecture and contains no secrets mapping or inheritance. The callee adds a required string workflow_call input and retains its manual choice input, original job and strict native evidence parser unchanged. Unsupported architecture reaches the first fixed closed whitelist before checkout/setup actions and fails; runner and setup-go bindings use the same explicit architecture. Both workflows retain contents:read permissions. Their concurrency groups remain distinct and unchanged; no privilege, default-branch mutation or merge is introduced. The caller's existing concurrency may serialize same-ref manual runs, which must still be observed individually.

Docs correctly route through the existing registered workflow on the feature branch, identify worker/Node precedence, and preserve the distinction between the read-only process prerequisite and full recovery or cleanup authority. The original failed dispatch created no native run per the root-provided observation; no historical artifact or log was fetched in this review.

Independent focused controls: YAML BaseLoader parse of both workflows; current-vs-HEAD semantic equality of existing job bodies and the callee with workflow_call removed; 1,152 old-condition equivalence comparisons with the flag false across push/PR/manual events; all 64 manual old-flag combinations with recovery true route exactly the precedence above; eight owned local shell whitelist cases accepted only amd64/arm64 and rejected invalid/injection-shaped strings silently. No compiler, package, SDK, root, application, container or native prerequisite command ran.

Exact copied source hashes:

- .github/workflows/reviewed-workspace.yml: f86905dd5c74cdd00582eb36287dec799bab27146c271b78fc3670cf20bd29bd
- .github/workflows/recovery-process-native.yml: fd86579bf80adab856cabeb6b32b8b5f2b2176d2efba2d89cc85ecad7ea33a41
- docs/RECOVERY_STATUS.md: 810f2794c67ba3aee05164a30d67748623549502339e6c18c1273320d49804cc

source-hashes.json SHA-256: fe6b2baa0ef0f9b38e3e362f7621d451333068a598c0ceb017e459cd1ab25a35. Exact snapshots are adjacent. Actual workflow registration/dispatch, native root test outcomes and source-bound receipts remain pending. No source edits were made.
