# 120 bounded backend implementation review

Reviewed the uncommitted manual plan/export increment over `02c6ca69cf08c45ff34275d41ad89cda2b867940` in an isolated copy. Scope: stage changes/model/tests, four-command CLI dispatch/tests, native required markers, and the requested canonical-build/PTY assertion harness deltas. No shared edits, delegation, daemon/provider calls or downloaded executable execution. Final reviewed source hashes and preserved controls/logs are in `anv-backend-manual-changes-120.hashes.json`.

## Result and corrected findings

No remaining confirmed blocker in this bounded manual-flow review. The final path is a separate, quiescent owner-controlled edited copy, with closed declared files/ancestors and native Lstat absence checks. It does not resolve119's Docker archive-only absence blocker or admit sandbox create/delete.

1. Initial new-plan validation accepted lower/mixed-case aliases of the reserved root manifest/attestation names. Four independent controls produced valid create patches. Final new-mode EqualFold checks reject all four; selected-baseline paths pass through the same validation. The initial failure and final passing source/logs are retained. Legacy V1/V2 loading rules remain unchanged.
2. Initial native gating accepted parent PASS despite all three link child tests being skipped. A synthetic extracted-source control confirmed this. The final gate requires symlink/hardlink/parent-link child PASS on every target and both socket child PASS on Unix. Eleven extracted native-gate controls pass their expected positive/refusal outcomes; these are parser tests, not native runs.
3. The Git interoperability helper inherited GIT_DIR. A synthetic distinct-directory control showed the product test passed while git init created a .git outside its own copyDir. Foreign text files remained unchanged; a broader initial text-mutation hypothesis was not observed. Final helper strips inherited GIT_* before supplying fixed configuration; the same control passes without foreign metadata creation.

The independently reported cancellation fix is present: CLI passes context, checks entry/prepublication; export checks between bounded operations and after patch rendering. Product pre-cancel no-output controls pass. This offers cancellation checks and bounded reads, not an atomic snapshot of a concurrently modified tree.

## Correctness checks

The canonical64KiB owner plan binds exact snapshot fingerprint and explicit text100644 convention, with sorted closed lists, path-component trie, 128-file union and1/16MiB content limits. Delete permissions remain a subset of selected baseline paths; create permissions grant no authority over unselected host originals. Empty-present uses membership; optional absence/no-op/all-authorized-deleted results work. Git extended headers represent empty creation/deletion without invalid zero hunks; mode is disclosed as convention. Product Git applies the patch only to a separate synthetic copy, checks the whole expected tree and unchanged originals.

Bounded ReadDir rejects unknown children and non-directory ancestors without an unbounded listing. Only native Lstat not-exist permits absence; secure-read, closed-root, special/link/type and size failures cannot become deletion. Independent controls pass genuine missing-subtree positives, closed-root/type/read-error refusals, exact128 versus129 union and16MiB versus+1 bounds. Additional CLI controls reject opposite signed/legacy snapshot authority in both directions and incorrect argument counts. Existing product controls cover wrong digest/signer, changed plan, no overwrite, key refusal, inert references, socket candidates and signed V2 downgrade refusal.

## Commands/results and harness follow-up

Final isolated command: `go test -race -count=1 -v ./internal/stage ./cmd/anv -run '^Test(Reviewed|BackendReview120)'`, Go1.27.4 with inherited ANV_* removed and local/offline toolchain settings. PASS: stage5.931s, CLI1.130s, including four reviewer groups. Initial product-only race run also passed stage2.503s/CLI1.139s. The first reviewer CLI run passed its assertions but failed its own read-only-fixture cleanup; corrected reviewer-only cleanup precedes the final pass, with earlier log/source preserved.

`harness-delta-controls.py`:15 expected outcomes pass, covering exact link/oversize export-phase refusals, a meaningful conditional zero-detach snapshot ordering positive, abort positive, and preflight-only/wrong-start/action/ID/duplicate/order/actor/timestamp negatives plus static build-recipe equality. The CLI build now uses the canonical native Linux candidate flags. Bash syntax and Python compilation pass. This does not establish fresh hosted byte equivalence or a native zero-detach snapshot result; those require actual new-source artifacts.

No broad backend/native suite was rerun by this reviewer. New six-platform native, hosted Docker/candidate-byte and broader product gates remain separately pending. Manual owner-copy export preserves119's unresolved Engine absence requirement; no Podman/recovery/barrier/online/VM/WSL2 authority or full-product qualification follows.
