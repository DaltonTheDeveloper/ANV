# Current ARM64 Homebrew installed-mode correction

## Observed native progress

Current run `47297856490`, ARM64 job `144921747183`, source head `392ae317cb1c05e750e56048f32f730195481c7e` / merge source `a9b7eddb3c24eb956359d3de208d8e3136ad6530`. Artifact `15822188587` was downloaded through the GitHub tool and verified as exactly 6468566 bytes, SHA256 `96903322e29a6d406a39be5ed868fb08e62e7a3d31ee5051b2841ff6a25a3971`. Eight bounded regular ZIP members were listed. Only the small setup/pending/command receipts and current job failure slice were read; neither archive payload was opened, and no historical artifact was replayed.

The current native pending receipt records UID/GID `45794`, kernel supplemental groups `[45794]`, and the fresh private directory role with the reviewed ordinary native roles and no `staff`. Command 25 independently reports the actual portable Ruby path, native UID, directory group list and legacy kernel list `[45794]`, after passing `Sandbox.nested_sandbox?` and `Sandbox.avoid_nested_sandboxing?`. Command 26 is the outside-policy actual `sudo -n /usr/bin/true` denial (exit 1). The preceding native IPv4/IPv6/private-IPC and denied outside-IPC controls completed.

The command log reaches 32 entries. The actual outer-sandboxed local formula install returns 0 and reports the installed keg. The next byte/hash, regular-file and nonsymlink checks pass. The exact current exception is `homebrew_package.py:345`, asserting installed mode 0755. **The installed mode value is absent from this native receipt; it has not been observed as 0555.** Native binary version, formula test and owned removal were not reached, so package completion remains pending.

## Exact pinned native semantics and bounded change

The current root setup identifies cached Homebrew commit `f0d978b35cf8803c7f3ac877e051949767470cd1`. At that exact revision, `Library/Homebrew/cleaner.rb` blob `3cdeafdcce9629bea70993543ef62a607c4566ec`, lines 44-62, normalizes executable paths to 0555, nonexecutables to 0444, and applies `path.chmod perms`. `formula_installer.rb` invokes `Cleaner.new(formula).clean`.

The driver therefore requires exactly 0555 for the installed binary, with its unchanged expected bytes and regular/nonsymlink checks. It additionally requires one hardlink, exact current fixture UID and private GID, retaining executable/read bits and rejecting set-ID/sticky or any write bits. The independently built archive remains 0755. No broad executable-bit predicate or 0755/0555 fallback is admitted, and no installed file is chmodded/repaired.

Before the exact mode assertion, the existing `pending.json` receipt now records a closed numeric installed-binary metadata record (`mode`, `uid`, `gid`, `links`, `expected_mode`) so the next native run preserves actual facts even if normalization differs. The helper, group policy, no-sudo assertions, cached Homebrew, outer SBPL/network policy and workflow evidence path are unchanged.

Python compilation and scoped diff checks passed. No unchanged tests were rerun or mirror-only tests added. Three-source freeze: `anv193-mac-installed-mode-hashes.json`; changed driver SHA256 `6fed87e4f975213d0d2ca867310cf21e49ec686536b751ab479c97f4fb85fcb2`. Independent static review found no blocker; it performed no unchanged test, native execution or historical replay. Review `anv193-mac-installed-mode-security-review.md`, SHA256 `94e1669645f3c554a319f84d5ca6a0470078b7d66151bdaf79d677c80da2ce42`; adjacent review-hashes manifest SHA256 `21e29d3617d75b764c1f45ec4f8eeb47e7f35a61724f11a8fa3ac411311662ec`. This is source review, not native qualification.

## Remaining native work

The next actual ARM64/AMD64 receipts must record the installed mode and satisfy its exact predicate, then complete binary version, formula test, owned uninstall/untap and unchanged synthetic-original checks. The current AMD64 job was still running when this ARM64 failure was diagnosed; its cause is not assumed. No macOS/root/Brew command was run locally. This is one fixed trusted local-formula component; it does not complete a native VM, interactive terminal, online agent account or full product release gate.
