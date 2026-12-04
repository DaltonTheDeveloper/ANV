# Fixed-calculator oracle verification addendum

Follows the unchanged finding report `/workspace/scratch/anv189-boundary-probe-security-review.md` (SHA256 `170b7dc0a513b0680daeec30bc3e27bfd681f6c70f6c6d57e33c09e65c2240e8`). Frozen two sources in the adjacent manifest; snapshot `/workspace/scratch/anv-security-oracle-fixed-q4_yfgs9`. Read-only review and isolated authored controls only; no model-returned source, provider credential/request, daemon, privilege or native platform execution.

**Verdict:** the Medium exit0-before-assertions acceptance finding is resolved for this fixed synthetic fixture. No remaining scoped blocker. This is not a generic application verifier or actual model/native acceptance.

Only the final OFFLINE retest gates bounded ordinary single-link calculator source before launching unittest. It parses raw bytes using the importer-compatible source encoding, then requires the exact pure `add(left, right): return left + right` AST, allowing comments/formatting and one inert module docstring. Imports, process exit, decorators, defaults, annotations, type parameters, extra expressions/statements and hidden code via encoding cookies refuse. The existing online boundary-only precheck still accepts the initial subtraction bug; arbitrary real-agent workflows are not restricted to this synthetic function.

The original issue let candidate code terminate its unittest interpreter successfully before any assertion. With exact pure source, trusted restored tests, a fresh offline guard and no prior untrusted execution/writers, that candidate-controlled execution path is removed. Preserve those fresh-fixture assumptions; this is not a universal concurrency or arbitrary-code test attestation. Returned code remains unexecuted on the host. Existing Windows-path-data/no-Win32-I/O and partial-share-anchor limits remain.

Actual reviewer command: `python3 -m unittest -v test_online_boundary_paths` in the isolated snapshot. PASS6 tests in0.192s. The test uses explicitly authored harmless child specimens to reproduce the old exit0 with no assertion marker, proves unsafe candidates cannot invoke the launcher under the new gate (including a source-encoding bypass), and runs the valid pure specimen with actual trusted assertion marker. The four path-probe controls also pass. Log `oracle-controls.log`. No actual agent patch was imported/executed.

Real authenticated Codex work and fresh native offline retest still require actual account/image/backend execution. No past failure, native platform or full-product gate is relabeled by this correction.
