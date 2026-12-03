# Phase158 early backend diagnostic review

Read-only design review against committed `4fdca57cbc60e9529f628c1b68d5edbe6f8421b7`. The working-tree implementation began during review and is not approved by this early report; hashes below are exact committed baseline bytes. No implementation edits, tests, provider/native execution or delegated work. The reported phase158 job observations were supplied by the parent; no underlying failure cause is established here.

The proposed closed diagnostics can identify useful boundaries without changing authority. In particular POST201 followed by inspect200 does not prove the pre-start schema check or exec-create ACK gate succeeded. Empty exec id/wire likewise does not prove no create request was dispatched. Distinguish create exchange/candidate receipt, pre-start inspect exchange, pre-start schema, created-ACK gate, start-begin gate, terminal inspect/schema/deadline, and final ownership/native/terminal-ACK gates. Preparation needs separate version-read, info-read and readiness-policy labels. These remain observed failure boundaries, not a diagnosis or permission to retry.

The significant compatibility risk is g.failAt: baseline g.fail returns only Err, while existing g.failAt wraps BOTH Err and its cause with %w. Replacing a new g.fail site with existing g.failAt(stage,e) would add e/context/unknown sentinel memberships and expose raw text. Globally changing failAt to copy-only podmanStageFailure(Err,...,cause) would instead remove existing transition callers' cause memberships. Preserve the original chain separately per call site: new fail-to-label sites must retain the Err-only base and copy only a trusted lower.stage; old failAt sites must retain their original base memberships while displaying closed text. Invoke each original fail/close/cancel operation the same number of times; do not add fail once in the caller and again in its replacement helper. Existing hooks may already fail before the outer owner fails, so do not silently normalize those nested counts either.

An optional display field may sanitize Error without changing Unwrap. It must contain only fixed trusted error labels; never format an arbitrary base, URL/net.OpError, provider body, path or guest argv. Keep Unwrap returning the exact original base/chain, do not join the display error into it, and keep auxiliary lower causes out of the chain where they were previously display-only. Test errors.Is/errors.As against original Err, mutation-unknown, context cancellation/deadline, a private sentinel and multiple wrapped/joined errors, plus a private-string canary in Error. Only typed internal closed stage metadata may cross a display-only boundary.

GET labeling must retain the existing whitelist, same authenticated connection, 10s child context, 3s header timeout, body bound, postidentity and JSON checks. Use fixed version/info/container/volume classes rather than resource text. Capture context/transport classification at the original refusal point before deferred cancellation. Preserve current short circuits: a body read/bound failure must not newly call current; response status must still prevent body/schema work as before. Keep both version and info reads unconditional before checking either error, then preserve version-error/info-error/readiness precedence. Do not re-read either endpoint to produce a label.

For execFiniteGated, a named-error defer should wrap only a nonnil original returned error and leave every partial result field unchanged. Preserve the candidate/id separation, execBlocked transitions, create/start/terminal hooks, attach joins and postnative checks. Splitting expressions is safe only when left-to-right short-circuit order and exact call counts remain identical. In particular created precedes start, and an existing error or missing terminal result prevents the final native check. A first-registered diagnostic defer runs after later session/terminal cancel defers; it must not infer status by reading an intentionally cancelled child context at that point. Snapshot any status at the original branch or use only the fixed stage.

Meaningful final verification should compare ordered call traces for success and every short-circuit failure, old-versus-new errors.Is membership and result bytes/IDs/flags, one-shot fail/close behavior, and private-text non-disclosure. Retain actual failed attempts unchanged. No extra API read, deadline extension, retry, journal event, successful result, cleanup authority or root-cause claim follows from improved labels.

Committed baseline SHA256 values:

```json
{
  "internal/guard/podman_operations.go": "de4dd7e8647a77f85a146bb33a12c21d485ef4dbc62a62aea4fdc96fa09faefe",
  "internal/guard/podman_api.go": "acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b",
  "internal/guard/podman_exec.go": "cbffa1b6efcf263fd4ec1e89c85217dbbbb7a1d3e4cd15930acabd3afbc1cd63",
  "internal/guard/podman_provider.go": "9fb477c9c3838181e1685324340215597a0410aa4123ef0151218d41f6de66e3",
  "internal/guard/podman_resize_test.go": "1e6d7c26eab0e84119aa9a904e731e1d7c3f460bf4fd68f9f6c8b5bbc4dd1dd9",
  "internal/guard/podman_owner.go": "03d3dd134861faafcee4f40f19600b5674d90422aef7501b59c21dc8bb678449"
}
```
