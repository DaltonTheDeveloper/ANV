# Phase193 Homebrew installed mode: narrow security review

No confirmed scoped blocker in the single frozen driver delta (`harness/homebrew_package.py`, SHA256 `6fed87e4f975213d0d2ca867310cf21e49ec686536b751ab479c97f4fb85fcb2`). Source snapshot: `/workspace/scratch/anv-security-mac-mode-k6iasuy5`.

The installed executable assertion now requires exactly0555, consistent with the cited pinned Homebrew Cleaner executable normalization, while the input archive's independent0755 expectation remains unchanged. This removes owner-write permission from the accepted installed file; it does not admit0755 as fallback. Existing exact binary hash, regular/nonsymlink and version/brew-test/link checks remain. The delta adds single-link and exact current fixture UID/GID checks and records numeric observed installed metadata before refusal, improving the next native diagnosis.

This is static one-file review only. No unchanged tests, Homebrew/macOS/root operation or historical artifact replay was run. The prior job is reported to have failed the0755 assertion, but its actual file mode was not retained; I do not infer an observed0555 or declare the native failure repaired. Exact mode/owner/link behavior, brew test and owned uninstall still require actual native acceptance. No agent/guard policy or global permissions are changed; full-product gates remain pending.
