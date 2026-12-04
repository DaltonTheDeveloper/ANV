# Review: macOS Homebrew evidence path

Verdict: no scoped blocker. The actual diff changes exactly the Homebrew fixture output argument and matching artifact-upload directory. Both now use `/private/tmp/anv-homebrew-evidence-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.artifact }}`.

The path is absolute under the native macOS temporary parent. GitHub run ID/attempt are trusted generated values; artifact suffixes are fixed matrix literals (the two applicable values are darwin-amd64 and darwin-arm64). They add no slash, traversal or shell expansion from user-controlled values. The shell argument remains quoted. Run/attempt/matrix distinguish retries and architecture jobs. The helper still requires a new nonexistent output path; collision fails instead of adopting prior evidence.

This makes the output parent reachable by the dropped fixture account without changing source/cache custody, UID/GID/group checks, sandbox policy, sudo controls, expected subprocess statuses or install/test/remove acceptance. Both frozen helper hashes remain unchanged. The native-core-success, Darwin-only and cancellation conditions remain unchanged. The upload path matches the actual producer argument exactly.

Workflow SHA256: `a9740ac47e1e3cdd91051adc3c9bbb582741a1270d186490599398942e7b8115`.

This is a source-only two-line review. No tests, native commands or historical evidence were replayed. No native success or final candidate is inferred from the path correction.
