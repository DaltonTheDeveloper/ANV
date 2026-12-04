# Review: phase 194 native terminal test registration

Verdict: no scoped blocker. Reviewed only the insert-only terminal_tests block in harness/native_core.py. Source SHA256: `ae88390d4a3691fade4ff15b69244fe748718174fe25ad0a79b6f3e24ac44b78`.

The block consumes the existing actual native `go test -count=1 -v ./...` stdout after its successful process exit. It requires exact top-level PASS lines for four new CLI/profile tests, two ANSI/session controls, and the applicable Linux/Darwin native PTY or Windows ConPTY/key/endpoint tests. All 13 named definitions exist uniquely, match their exact source names and are selected by the fixed native OS. Listed parent tests have no skip path; separately skipped subprocess-only helpers or the Windows-inapplicable UTF8 enrollment test are not used as substitutes. Their parents require real child stage/I/O/cleanup outcomes.

Static AST/diff inspection confirmed the old file is recovered exactly by removing this inserted block: no previous check, invocation, timer, report boolean, source binding or status requirement changed. Exact PASS matching cannot accept a top-level SKIP. The existing native GOHOSTOS/ARCH/target check and fresh -count=1 invocation remain intact. The added summary explicitly separates terminal/profile/display components from guarded/real-agent acceptance.

No tests, native commands or historical evidence were replayed in this review. The registration does not itself demonstrate a new native success, interactive guarded/model workflow, or aggregate product gate.
