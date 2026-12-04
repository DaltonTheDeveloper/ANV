# Native reason-phrase reader correction

The only Python parser AST change from11bbd4b replaces the literal reason phrase
with exact HTTP/1.1 and101 plus an optional bounded visible reason. Actual native
`UPGRADED` is accepted alongside the portable fixture's `Switching Protocols`.
Wrong version/status,1010, tab/NUL/oversized reasons, forbidden headers, malformed
frames, wrong output, truncated/capped bytes and missing genuine EOF still refuse.
No production Go, service policy, request/result check, timeout or cleanup scope
changes. The fixed command/receipt/admin review108 remains unchanged.

Independent review110 preserves exact old/new hashes, the original failure,
48 actual-row replay,68 boundary expectations and whole-parser AST comparison.
Root runs all18 Python groups successfully; the focused eight groups pass.
These controls and corrected posthoc reading do not qualify the16 unrun cases.
Source-matched full native publication/core/backend/Docker/source rerun remains
required. All80 full-product gates stay pending and release BLOCKED.
