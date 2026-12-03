# Phase157 early backend design review

Read-only review at HEAD `d1367c0916a455a22d61a0f532b91c9ee3d0a188`. No implementation, tests, provider/native operations or delegation. Exposing the existing cleanup-only function through a thin native-owner adapter is a reasonable bounded increment. It does not add active-cancellation cleanup, recovered Work/results, VM/WSL2 or full-product qualification.

Preserve `podman_work_recovery_linux.go:12–83` eligibility verbatim: recovered valid original binding, unspent complete normal-Work seal, paused phase, no pending exec/resize/candidate/closing/done, recorded native parent/locator, and no previous container-remove-begin. Its fresh API/native observations and data-FD closure precede the sole existing remove path. Do not infer eligibility from resource absence, replay an unknown mutation, retry DELETE, create a seal or reinterpret V1 Docker records. The common exported function should validate explicit profile/state/image/canonical TX and call the existing owner-platform fence; the private loader's nativeChangesSupported check alone is not the explicit WSL exclusion. A Linux adaptor delegates only to the existing recovery; the non-Linux adaptor refuses.

Current successful recovery already has checked closure ordering. `c.remove` closes native custody before done, then its caller's named-error defer calls `c.close`, checking native/lease/state-root closures. The outer named-error defer checks API-root closure. The remaining generic journal/session closers are no-ops after successful transfer. Keep those errors observable through the exported return and print the success footer only after that call returns. Say explicitly cleanup-only/no Work result. A failure after deletion/done may still return no success message while the grant is spent. Footer writer errors/short writes must return failure without another recovery call; partial or even complete footer bytes cannot be recalled, so do not promise atomic/no-byte publication on writer failure.

In `cmd/anv/main.go:29–61`, add a closed exact work-recover dispatch inside explicit profile handling before the current isWorkChanges-only gate. Require both global flags, exactly IMAGE and TX, the same platform fence, and a fresh at most two-minute CLI child context nested within the caller. Keep profile-less/state-less calls, extra/key flags and ambiguous forms refused before any input read. Do not route this command through default Docker backend-recover or the vault recover command. No stdin reader, signer, snapshot, agent argv or files/status result is needed. The two-minute scope includes binding/tool checks, native measurement, retirement observation and closures; existing per-operation deadlines/no-retry rules stay intact. A timeout after a durable deletion boundary remains unresolved/spent, not retry permission.

For each architecture's recovery job, keep its current internal source-free case and add one independent canonical-CLI case, yielding two internal plus two CLI positives globally. Each CLI case uses a fresh original sealed prefix. While its original capsule still owns the lease, run and fully join the CLI refusal, then prove unchanged healthy prefix/native/resource facts before capsule.close. Only afterward run the CLI positive, requiring real process/stdout/stderr joins, the exact success footer, full native-bound done journal and exact original resource sets. Replay the same spent transaction and require refusal/no footer with unchanged complete record bytes/native IDs/resources. Distinguish a recorded expected refusal boundary from an unrelated service/context error; add a closed diagnostic label if needed without changing predicates. Do not close the capsule early merely to help the negative finish.

An actual pending/unsealed CLI refusal fits the existing finite-cancel controls. Run it only after the retained-proof journal lease and native observer handles have closed; placing it while the returned/refreshed journal is still open would test lease contention instead of seal eligibility. Require the unspent-complete-seal refusal, no success footer, and unchanged complete namespace, native identities and exact retained resource sets. Keep the existing private recovery refusal as its own control and preserve the dedicated profile/service/resources; public cleanup exposure cannot authorize administrator teardown of this pending state.

Reuse the existing 900s recovery-job context and process/job caps. The added CLI case is another real allocation/cleanup transaction, so record actual per-case timing and fail fast on its first failure; the proposal alone does not prove aggregate budget feasibility. Local parser/platform/pre-cancel/output-short-write controls and actual both-architecture active-lease/positive/spent/pending cases are meaningful acceptance. No numerical timeout increase or broader eligibility is justified here.

Relevant SHA256 values:

```json
{
  "cmd/anv/main.go": "f63a3d199d1a2fcf4294bf45719b7477a2a2ee37ea236d80241660666e92cf63",
  "internal/guard/podman_owner.go": "03d3dd134861faafcee4f40f19600b5674d90422aef7501b59c21dc8bb678449",
  "internal/guard/podman_owner_linux.go": "ebf443c42a7b70f57ad4bb34b731a990b332a60d4cd31452f9238cb755f96317",
  "internal/guard/podman_owner_other.go": "c7ad563148796d2111a432fe473086dd46a915d05c904d9a5980ceff1d4a434a",
  "internal/guard/podman_work_recovery_linux.go": "8b404a35ca92bde695f61f55c9cf62e81d5a21e87e31667e11814d3bce3f0960",
  "internal/guard/podman_work_cleanup_linux.go": "048d02e4072c96452b0ad173912051476e860b256e29590339b64be7b622324f",
  "internal/guard/podman_work_acceptance_linux_test.go": "473769c2bd47a3bbc78df9bc284c98e4db2bd7e68ed3d2e3e3761bcccc5eaaff",
  "internal/guard/podman_cancel_acceptance_linux_test.go": "bf302bd41795e9b42939404be99361ccb8f15adb47e2fc07bfcf05405c5c9346",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_journal_store.go": "7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64"
}
```
