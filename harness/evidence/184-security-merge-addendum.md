# Phase 184 bundle-cache merge security addendum

Narrow read-only follow-up to `/workspace/scratch/anv184-security-review.md` (unchanged SHA256 `428d5db53e575bd252617a447efcf5c27a634b6b5135db967de89acc2b0418ae`). Reviewed helper SHA256 `7f12bc9d71d8f7c0aec7d7803be592001ae9771d0961271f24a921420e8035b8` and test SHA256 `355a676e175fea8b3b7a9788d65d704d49e2680ddd28e41783cb8244c3c6854f`; snapshots and controls are in `/workspace/scratch/anv-security-184-kzwloqsb/merge-final`. The other three previously reviewed files are byte-identical. No account, privilege, native macOS, Homebrew, install or network operation was performed.

**Verdict:** no concrete unresolved blocker in the bounded merge delta. The earlier dest-must-be-absent assumption would refuse a real cloned `vendor/bundle` containing tracked Ruby libraries; this corrects a fail-closed compatibility issue without authorizing overwrite.

`merge_existing` defaults false; only the fixed bundle caller enables it. Before adding anything, the destination must be a non-symlink directory whose complete bounded inventory is an exact subset of the validated source inventory. Existing matching entries are skipped. Missing directories/internal relative links are added parent-first; missing regular files are reread and checked against their recorded mode/length/hash, then opened with exclusive create, no-follow and CLOEXEC. The write loop handles partial writes and refuses zero progress; finally closes the owned descriptor. Full original-source and final-destination inventories must agree. External/dangling links, hardlinks, special/set-ID entries, mismatching or extra destination entries, size/count violations and ordinary existing-destination calls still refuse. Failed copies retain partial state rather than overwriting it on retry.

Matching existing files retain content, mode, inode and mtime; adding children can normally change parent-directory mtimes, so this is not an assertion that all directory metadata remains unchanged. No new alias or outside-path authority is introduced within the existing trusted-runner assumptions.

Actual checks:

- `python3 -m unittest -v test_homebrew_package.HomebrewFixtureCopyTests.test_tracked_bundle_subset_only_accepts_matching_entries_without_overwrite`, run from `/workspace/ANV/harness` against hash-identical snapshotted source: PASS, one group in 0.003s. It checks a real subset merge, retained existing-file inode/mtime, changed tracked-file refusal and extra-destination refusal.
- `python3 /workspace/scratch/anv-security-184-kzwloqsb/merge-final/write_controls.py`: PASS for repeated short writes producing exact bytes, and injected EIO closing the owned descriptor with the retained partial file refusing a subsequent merge.

These are unprivileged synthetic Linux checks, not actual Homebrew-cache compatibility or macOS qualification. All native prerequisites and two-architecture acceptance from the previous review remain pending. The original report and snapshots remain historical and unchanged.
