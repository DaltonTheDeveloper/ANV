# Phase166 final bounded independent security review

Baseline `1da1ec1d7c2290ca5080001fd4013ab17b6ea49d`, dirty eight-source implementation plus two scoped guides. No confirmed unresolved security finding. Early report is preserved separately. This review covers current public-input preflight only; no provider/platform/runtime qualification or release approval follows.

## Boundary and authority

work-plan-check enters only at argv0, uses the existing bounded regular/nofollow/single-link plan read and exact canonical/external-digest validation, and accepts exactly three arguments. The saved plan grammar still rejects nested check/run/save/recovery/key/network commands. Only previously validated leading selectors are stripped, preserving the original role-selected work argv. Outer key/runtime options remain rejected. Saved selector strings are opaque and no built-in backend dispatcher is called.

The private check callback receives nil input/io.Discard, returns nil files/nil status, checks its derived context and returns a newly allocated per-call sentinel. Only exact e==checked can classify completion. Unexpected nil is refused and an arbitrary same-text error cannot impersonate the sentinel. The original caller context is checked again before one fixed status line; output errors/short writes propagate. No stored paths, arguments, source bytes or values are printed. Existing role-selected signer/snapshot/change-plan/output-parent reads are intentional; aliasing a selector string with another owner input does not make that other role unreadable, as the guide explicitly states.

The sentinel error is what prevents the unchanged runWorkChangesUsing from reaching result checks, final authority reloads, PatchChanges and writeNew. It must stay an error on every callback success path. Exact reverse normalization removes only the new dispatch/helper/import/help additions and recovers the old complete main/work-plan source; all internal guards, original work preflight/execution function and workflow files are byte-identical to baseline. No runtime/profile/key/vault/stdin API, environment, cache, retry, mount, network or cleanup authority was added.

Success samples the INITIAL public signer/snapshot/change-plan and unused-output preflight. It does not perform the later post-execution reloads, reserve a path, guarantee atomic currentness or cache authority. Every run repeats initial and final checks. The fixed message and WORK_PLANS guide now say initial/no reservation and explicitly exclude runtime/image/platform/terminal qualification. The dependency example adds a check before its existing run; broader platform/backend/online scope is unchanged.

## Actual independent controls

Copied source to scratch before testing. Ran only `GOTOOLCHAIN=local GOPROXY=off /workspace/scratch/toolchain/go/bin/go test -count=1 -run '^(TestOwnerWorkPlan|TestSecurity166)' -v ./cmd/anv`: **10 top-level groups PASS,0.254s** (five old work-plan groups, three new preflight groups, two independent groups). This is local offline parser/closed-adapter testing, not actual ANV CLI/provider execution.

Product tests cover all four forms across default/state/profile selectors, exact fixed output/repetition, no execution runner/input read, saved-plan integrity, current source/plan/signer mutation, existing/missing output parent, digest/cancel refusal, later work-run refusing changed authority, outer option/arity rejection and write/short-write errors.

Independent tests use Linux FIFO profile and dangling-link state selectors for all four forms. They pass without type/backend checks or selector mutation, then a later owner patch file causes refusal with no output or intent alteration. A coherent nested-check digest is still refused. A legal all-deleted legacy PTY plan passes preflight without creating a patch; this case makes patch suppression meaningful even where an empty result could otherwise form a valid deletion patch.

Two scratch-only callback mutations are detected. Replacing the sentinel with a fresh error having identical text makes the positive fail, confirming identity rather than text recognition. Replacing the sentinel with nil lets the underlying all-deleted PTY path write a synthetic delete patch before outer nil-result refusal; the independent test catches that publication. These are deliberate regressions executed solely in isolated public-fixture unit paths, not defects in current code or provider/guest executions. Current source bytes were restored and match the final manifest.

The extended actual primary-assembler test **1 method PASS,1.787s** using six synthetic candidate/source fixtures; both work-plan flags are tested missing/false/integer1 and true target provenance. Candidate bytes are never executed. Independent direct supplemental validator controls require exactTrue for the new preflight flag, refusing missing/false/integer1 with a true positive. The local Git/source operations are synthetic/offline. Source-preservation assertions and `git diff --check` pass.

An initial independent FIFO/symlink fixture cleanup failed because the shared test cleanup walk attempted chmod through its dangling selector and stopped before normalizing the read-only snapshot. Product groups passed. The independent fixture now removes only its own selectors before shared cleanup; the final10-group run passes. Original source/log are preserved and classified as a reviewer fixture correction.

## Native proof and limits

native_core requires all three new exact PASS markers in the uncached suite and performs all four compiled check forms: exact positive output, wrong digest, changed change-plan refusal, restore/positive, unchanged saved plan/no patch. The new `owner_work_plan_preflight_native_cli_verified` must be exactTrue in both supplementary inspection and primary assembly and is retained per assembled target. Existing required flags, native cases, workflows/jobs and bounds remain. Actual six-native execution of these new cases is pending; previous source evidence is historical.

The root/native/provider/terminal behavior is deliberately unchecked by the new command and unexecuted by this reviewer. No installed ANV/downloaded binary, daemon, network, privileged operation or CI was invoked. No product files were edited or delegated. Fixed output can itself fail or publish a prefix; no atomic status guarantee is implied. The full80 cross-platform/backend/online gates remain pending and release/publication stay false. Windows/macOS native check semantics and all other required platform integrations still require actual source-matched acceptance.

## Guide-only wording addendum

Verified the sole post-review guide change: `Six native CLI forms` → `Six native CLI targets` in docs/WORK_PLANS.md. Reversing only that phrase exactly recovers the previously reviewed guide SHA256. This corrects target/form terminology; no new acceptance claim or implementation change follows. The eight code/test/harness source hashes and other guide hash are unchanged. No additional tests or broader review were run. Original final report and manifest are preserved as adjacent before-guide-prose copies.
