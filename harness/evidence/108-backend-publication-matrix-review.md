# Bounded publication-matrix harness implementation review

Final result: the identified evidence-parser gaps are fixed and independently retested. No additional confirmed parser/wiring/workflow defect remains in the reviewed final source. This does not qualify an actual native matrix case, administrator cleanup, provider barriers/recovery or full-product completion.

Baseline `543d7dde306bcfec3b0288425e6bd73510908338`; initial isolated snapshot `/workspace/scratch/anv-backend-publication-matrix-37f2ejef`; first correction `/workspace/scratch/anv-backend-publication-final-nqcltli5`; final selected-file snapshot `/workspace/scratch/anv-backend-publication-final2-mwbuxxrb`. The independent early design report and hashes remain unchanged. Scope is `publication_matrix.py`, its tests, discovery driver, new/modified workflows, native marker integration and design wording. Go fixture sources were copied/read for context and are independently reviewed separately; production Go is unchanged in this increment. No shared edits, provider/daemon/privileged/network execution, credentials, real project inputs, commits, pushes or delegation were used. Local subprocess controls used only the Python interpreter and reviewer-owned temporary argument paths.

## Findings preserved and corrected

Initial parser `9b4b61d8fa152ab1391a00f8b51be4c190b90f04cb53841fc2ba5716911b900b` accepted a forbidden `Content-Length: 0` on the101 stream, an unknown journal field, noncanonical leading whitespace after a fully repaired chain/trace, an unknown locator `nodes` field, and a contradictory global `FAIL` trailer. A separate control confirms actual `cgroup_nodes=[]` was also accepted. The first five-control source used `nodes=[]` as an extra-key mutation rather than clearing `cgroup_nodes`; both precise cases and their outcomes are retained. Ordinary nonzero Go failures were already prevented by the checked subprocess wrapper; the global-trailer gap was in the standalone parser contract.

The first correction `4ce3055e10769e08b69b229d977ed1caf646106ac3ea1a3516bc3396a43a161c` added closed ordered canonical record/intent/Parent/locator checks and stream/trailer refusal. It rejected the original controls but still accepted reordered stored intent binding or locator init objects, and float-valued binding version/native PID, because nested dictionary equality ignores order and equates integer/float values. These counterexamples also rebuild all links and trace hashes, so rejection cannot rely on stale hashes. Final correction validates stored/external binding schemas and canonical typed native identities explicitly. All original and nested counterexamples now refuse.

Final checks preserve the distinction between recorded claims and native facts: closed compact record envelopes, native ID/binding/Parent/locator predicates, exact expected event/state/promotion/poison outcomes and chain/trace relationships do not make serialized metadata cleanup authority. The actual Go trace separately uses the production model. The raw original201 receipt, complete finite101 stream/EOF and exact synthetic outputs are required where appropriate;101 is never a terminal ACK. Exact original execution/connection/CID associations, inspection status/order, producer POSTs, complete paired traces and dial/write-count consistency remain enforced.

## Driver, checkpoints and workflows

The matrix branch runs only after the existing basic/two-fault probes, only with managed mode, and uses the closed eight-case shard selection. Every invocation retains the existing180-second fixture/210-second checked process bounds. `forward_pending` is set before pre-case checkpoint creation/write and cleared only after process success, strict parse/teardown validation, appended completed row and successful post-case checkpoint. A checkpoint remains `qualification_pass=false` and `cleanup_authority=false` even after all eight cases. Only an exact final eight-row report and all baseline caps can qualify a shard.

Twelve extracted driver cases verify the valid eight-invocation path and normal-mode zero-invocation path, plus pre/post/final checkpoint failure, checked nonzero, second-case timeout, malformed JSON, skip, duplicate output, wrong case and false teardown. Every failure stops subsequent cases, leaves the matrix cap unset and `forward_pending=true`, and reaches the actual existing retention guard with `cleanup_ok=false`. A failed final checkpoint retains even after eight validated cases. A complete checkpoint never authorizes adoption or partial qualification.

An AST comparison removes only the new import, shard CLI/managed-only guard and optional matrix branch. The entire remaining discovery program equals the pinned baseline, SHA-256 `868f1375a84e2dd1849b8f3519513bdae52164763c56149f7d5108a908e0c028`. This preserves baseline/default work, old deadlines, diagnostics and service-running/exited/None retention branches. The new workflow expands exactly amd64/arm64 by exec/phase, with the correct Ubuntu runners, fail-fast false and a new60-minute aggregate cap; the existing15-minute backend workflow is unchanged. Workflow YAML/native marker/test integration was inspected statically, not run on hosted workers.

The design document accurately describes fresh-case source-free scope, retained original receipts, existing budgets, incomplete checkpoints and pending native evidence. Full fault/crash/lost-reply/late-action/barrier/recovery/Work/product claims remain false. Current trace measures producer request/journal paths; it does not purport to count every full validation API read.

## Verification

- Initial six Python unit groups pass, demonstrating why the independent mutations were needed; original and intermediate sources/logs are retained.
- Final `python3 -m unittest discover -s harness -p test_publication_matrix.py -v` passes all seven groups in0.794s, including16 synthetic positive shapes and the expanded refusal corpus. These are synthetic parser controls.
- `anv-backend-publication-final-controls-543d7dd.py`: all14 independently mutated invalid shapes refuse, including stored/external bindings and native identities.
- `anv-backend-publication-final-wiring-543d7dd.py`: all12 described wiring expectations pass.
- Python compilation passes. All three public parsing/checkpoint entry points refuse under optimized Python.
- The actual extracted checked-call helper returns on local exit0, rejects local exit7 and raises `TimeoutExpired` for a tightly bounded interpreter control. Both valid shard names without managed mode, and an invalid shard, exit2 before creating output or invoking provider work.
- Static YAML expansion confirms four distinct correct runner/shard combinations; normal baseline AST preservation passes.

Exact final primary sources:

- `harness/publication_matrix.py`: `1294d505c694ed3919426ebda10afb0e2d1537bf72e4775a4b7adf7a35729067`
- `harness/test_publication_matrix.py`: `cf499ee505dcac9d0235affc07f2617adf12f6db63f4e28166afeb3003964509`
- `harness/podman_discovery.py`: `f4a39b23b7f125a57e38507b9c1aec2179acdc4ce168c1e406a593a76ce7f4c2`
- `.github/workflows/publication-matrix.yml`: `81439e14ec23cd3597f2424a49536130752285ed098aea4534c584b6bf91b312`
- `docs/design/PODMAN_PUBLICATION_MATRIX.md`: `1f20b8990c37c8f03ea51d05e79b49e89db2e19e195dd84921630a238544f2eb`

All initial/intermediate/final source hashes, copied Go context files and control/log hashes are indexed in `anv-backend-publication-matrix-implementation-hashes-543d7dd.json`. The existing early report is not overwritten. No actual matrix fixture was executed by this reviewer; source-matched native shard runs and artifact checks remain required. Administrator receipt/execBlocked scope remains the separate security review. No full-product gate is waived.
