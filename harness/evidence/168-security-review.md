# 168 bounded independent capability implementation review

Baseline `49f29530bea4a3575e7bcb5419b982975cf37839`, uncommitted source-free Podman capability increment. Reviewed the eleven requested sources, then completion.py/test_completion.py/verify.yml additions and three usage documents. The unchanged shared receipt-chain helper is included as a dependency. Read-only production repository; all test changes/copies are under `/workspace/scratch/anv-security-168-xc0jm20u`. No provider/daemon/root/network/CI operation, real credential, downloaded executable or new subagent was used.

**No unresolved confirmed blocker in this bounded scope.** My F1/F2 and the separate backend review's residual type issue are fixed below. No actual Podman capability or native architecture qualification was performed here. Existing Work/provider/cleanup/platform primitives and Docker behavior are unchanged; native acceptance remains pending.

## F1 — Low: cancellation during status publication returned success — fixed

Initial cmd/anv/podman_capability.go returned the writer error directly after a successful-length status write, omitting a post-write context check. A synchronous writer that canceled the context then returned len,nil made the command return nil. The independent copied Go regression failed before and passes after. Final code preserves original writer error/short-write priority, then returns the derived context error. Already published bytes cannot be undone; documentation correctly makes no atomic output promise.

## F2 — Medium: impossible/contradictory native record proof accepted — fixed

Initial Python capability validation checked the35 event kinds/generic chain and intent binding only. The supplied positive fixture had no native authority fields. Independently repaired chains with foreign native binding/CID, reused exec IDs, missing native fields or nested auth material were all accepted. This was evidence linkage, not an execution or sandbox bypass.

The final reader checks the closed per-record shape/nulls, intent identities, acknowledged CID against the native locator, original binding and parent root/graph identities, typed closed locator/init/cgroup nodes, and two distinct exec IDs. Unknown nested fields refuse. A complete native-shaped synthetic positive remains accepted; all five original corruption intents now refuse. Controls were refined against the complete positive so rejection is not merely caused by the old minimal fixture.

The backend reviewer subsequently found a Low residual: Python dictionary equality let nested version2.0 equal outer integer2. I independently reproduced acceptance in both intent and retirement binding copies before that fix. Final _same_binding requires identical field types and values; both repaired float controls now refuse. Backend attribution and separate before/fixed logs are retained. The actual native Go loader remains authoritative for filesystem identity and provider facts; this narrow reader is not a substitute for kernel/model execution.

## Scope/invariants checked

- CheckPodmanChanges accepts no source/vault/key/stdin/auth/arbitrary-program argument and passes fresh constant text, exact capability/optional candidates and fixed /bin/sleep0 to the existing finite owner API. It propagates the original typed error before results, then checks cancellation, exit0, exact one constant file and empty captured channels. Guest output is never published by this check.
- The CLI requires both unique selectors and the existing native platform gate, validates the exact command/image shape, uses the bounded existing two-minute owner adapter and emits only fixed status. Default Docker and secret/saved-plan/recovery grammars are unchanged. Unsupported platform/VM/WSL2 and unknown outcomes retain their prior refusal semantics; no fallback or cleanup grant was added.
- Only legacy native Work shards call the new actual fixture, before project/key/vault setup. Separate private state first refuses uninitialized, then initializes and executes the actual CLI with a held-open input writer. Bounded capture exposes only Writer, preventing ReaderFrom bypass. Success requires joined EOF/process, exact status, restored resource sets, native-bound loadV2Journal done/work/sealed/no pending and checked observer/input closure before true flags. Failed fixture state is retained. These native paths were inspected/compiled, not executed here.
- The strict legacy reader is wired to actual selected image and CLI digest, commands/channels,35-record chain and original associations. Native-core requires the portable unit groups and Linux capture-bound group. No job matrix or provider timeout/operation protocol changed.
- Source freshness now includes the new reader/tests and previously omitted imported publication/control dependencies. The AST dependency-closure regression is registered; my control passes with the actual paths and fails individually for five omissions. CI registers the new receipt tests. This strengthens future invalidation; no completion gate was promoted.
- BACKEND_CHECKS/README/BACKENDS accurately describe generated-only allocation, explicit profile/state setup, empty captured output, unknown retention, no cached authority and pending actual/native/VM/WSL2/online coverage. A successful check concerns its new finite transaction, not an empty service or previous work.

## Verification actually executed

Copied initial capability Go groups: guard PASS1.028s, CLI PASS1.029s; initial Python3groups PASS0.053s. Independent publication-cancel regression failed before. Fixed focused race plus unchanged independent cancel control: guard PASS1.030s, CLI PASS1.019s. Final receipt4groups PASS0.064s, including coherent hash repairs and optimized-mode refusal. Independent five semantic record controls, two nested float before/fixed controls and actual AST closure positive/five omission negatives pass as expected. Exact commands, code and logs are retained. git diff --check passed. No broad suite or actual native/provider test was run by this reviewer.

Actual AMD64/ARM64 capability acceptance must still run in the two unchanged legacy jobs and produce complete source/image/CLI/journal/resource receipts. Unit mocks and synthetic receipts cannot replace that evidence. Earlier native failures keep their unknown causes. Full80 cross-platform/VM/WSL2/online/release gates remain pending; no publication or merge authorization follows.

Exact initial/intermediate/final source, docs and control hashes: `/workspace/scratch/anv-168-security-capability-final.hashes.json`.
