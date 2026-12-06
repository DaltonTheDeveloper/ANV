# Worker architecture workflow routing review

No scoped blocker in the frozen `.github/workflows/reviewed-workspace.yml` delta, SHA256 `61bea30725386f470b39a55258edc7ab045ffed9636b5a72a15541592f671fc2`, compared with HEAD `8824fc55dd612d6b55ababf932e404b4b3ebe737`.

A duplicate-key-checked YAML object comparison confirms the only changes are the declared `worker_architecture` input and the isolated worker-installer job's architecture-specific name, runner, environment value, first validation step, setup-go architecture, quoted build-context argument and artifact name. Every other job, condition, permission, concurrency setting, timeout and step body is identical. The worker-only job remains explicit manual dispatch only; mixed real/preflight flags retain the existing exclusion from provider jobs. Its same role-separated driver and exact single public JSON upload are unchanged and it has no secrets reference.

The typed choice defaults to `amd64` and permits only `amd64`/`arm64`. The first shell step rejects empty or unexpected values before checkout, setup actions or builds. Eight inert shell controls passed: both supported values succeeded, and empty, unknown, newline, semicolon, command-substitution-shaped and option-shaped values exited one with empty streams. The input is supplied through a job environment value and quoted as `"$ANV_WORKER_ARCH"`; it is not interpolated into shell program text. Hosted runner selection occurs before this validation, so an unexpected value would allocate the AMD64 runner and then refuse; it cannot reach build actions.

Runner labels match the existing native matrix (`ubuntu-24.04`/`ubuntu-24.04-arm`). Setup-go and the closed-choice public build-context tool receive the same architecture; the Go build runs natively on that runner. The build tool selects the corresponding existing lock entry. Checkout/source selection and installer invocation are unchanged.

This is a workflow source review with targeted shell controls, not new ARM64 installation proof. No artifact, prior baseline suite, external runner or native installer was executed/read. The successful prior AMD64 acceptance can remain distinct while a fresh ARM64-only dispatch supplies native evidence.

Manifest: `anv-worker-architecture-workflow-review.hashes.json`, SHA256 `511559fb9121200380fa55cf843ee957e1c95314bb3844487333209661ad8392`. No repository edits were made.
