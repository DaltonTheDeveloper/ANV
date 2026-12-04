# 183: original Podman success and the current macOS package failure

Pulled first; read AGENTS, handoff, final report and release gate. Updated the
mandatory contract before edits. Same branch/draft PR #2. This increment records
actual results and the review path; it changes no runtime, guard or fixture code.
Full cross-platform release remains BLOCKED, all80 aggregate gates pending.

## Verified finite Podman components

Run [47253707959](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47253707959),
PR head688ef9449fac89f82a9b73bb6034a0bf4974fddc, has both remote jobs SUCCESS:
AMD64 job144775599986 and ARM64 job144775599917. The actual checkout is
d6b494305c99d328a8793b9222d08fdb468e1801, complete tree
bc841d495ff9fec37edeb8af0ae19ef24fcb510b, equal to the PR head tree.

[Verification/pins](183-podman-verification.json) and original ZIPs
[AMD64](183-original-podman-finite-work-amd64-remote-signed.zip) /
[ARM64](183-original-podman-finite-work-arm64-remote-signed.zip) retain the actual
producer evidence. API ZIP digest/size, regular bounded inventory/complete EOF,
exact source driver, strict report/stream/footer/manual patch replay/native
hash-linked journal/nonce/process-and-I/O outcomes pass. Five cases and five
guarded transactions are present per architecture. Candidate binary hashes match
the corresponding previously inspected native Linux Debian payloads. Native
prelude fingerprints match the producer claims; the full preludes were not
independently replayed in this increment.

These are original receipts inspected here, not independent native execution or
whole-backend/platform qualification. Sourcec836 and31a AMD64 full-case300s
timeouts remain retained and unexplained. The newer pass does not diagnose them.
Desktop VM/no-share, WSL2, PTY, online agents and complete recovery are not proved.

## Current native status and exact Homebrew blocker

Run [47257503373](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47257503373),
source90f1a7cfe8a1eb66946040a849b1bd1fdac42cb2, has four Windows/Linux native
jobs SUCCESS, both macOS jobs FAILURE, assembly SKIPPED. [API snapshot](183-native-status.json).
Other full native payloads were not reread. The AMD64 macOS failure's detailed
cause was not separately inspected; do not substitute the ARM64 receipt for it.
The ARM64 pending checkpoint names actual checkout
91cb643a0f201af3dbdf1cab1ba18bd1d1027d4d; full tree
3e8de695813d1dbbf5593dea72c6d742422d960c equals that PR head tree.

The original ARM64 Homebrew ZIP passes API size/digest and selected-original-member
checks. [Artifact pins](183-homebrew-failure.json),
[all30 original commands](183-original-homebrew-arm64-commands.jsonl) and
[pending checkpoint](183-original-homebrew-arm64-pending.json) are retained.
The complete6.4MB ZIP remains in Actions/local scratch rather than duplicated here.
IPv4/IPv6 outside positives, sandbox startup and inside EPERM controls pass.
Private temporary Unix bind/connect/accept/exchange passes. Outside direct,
sibling-prefix, parent-path and symlink bind and separate-connect positives,
inside negatives and no-incoming controls pass. Fixed recognized brew settings,
prefix/repository/cellar/list and own local tap initialization also pass.

The final install exits1; its original stdout contains
`sandbox-exec: sandbox_apply: Operation not permitted` and an inner build process
exit71. Installed Homebrew7.0.17, Git HEADf0d978b35cf8803c7f3ac877e051949767470cd1,
uses its own Sandbox.run_or_fork for build and test. Successful installation,
brew test, removal and state restoration are NOT established. Unknown/partial
fixture state is retained, never adopted or force-cleaned. Toolchain/tap warning
suggestions in stderr are not accepted as the cause or as instructions.

Source inspection at that installed Homebrew commit finds
`HOMEBREW_AVOID_NESTED_SANDBOXING`: it skips only its inner sandbox when already
sandboxed, using a custom prefix and an unprivileged user. The existing default
prefix fails those prerequisites. A generic macOS HOMEBREW_NO_SANDBOX switch was
not established. No environment bypass, fake inheritance descriptor, policy
relaxation, source patch or runtime authorization is added here. Next implement
and review a supported fixture path while retaining the mandatory outer policy,
or retain an exact reproducible package blocker and continue independent product
work. These package controls grant no ANV macOS agent/backend isolation.
Pinned Homebrew source: [shared sandbox](https://github.com/Homebrew/brew/blob/f0d978b35cf8803c7f3ac877e051949767470cd1/Library/Homebrew/sandbox.rb),
[macOS detection](https://github.com/Homebrew/brew/blob/f0d978b35cf8803c7f3ac877e051949767470cd1/Library/Homebrew/extend/os/mac/sandbox.rb),
[installer](https://github.com/Homebrew/brew/blob/f0d978b35cf8803c7f3ac877e051949767470cd1/Library/Homebrew/formula_installer.rb)
and [test command](https://github.com/Homebrew/brew/blob/f0d978b35cf8803c7f3ac877e051949767470cd1/Library/Homebrew/dev-cmd/test.rb).

## Reproduce and review

Fetch source688 and actual checkoutd6b4943 without modifying your work branch.
Check both public ZIP SHA256/byte lengths against183-podman-verification.json;
extract only bounded regular members into a fresh directory. Load each original
remote/remote-work.json and invoke source-matched
`harness.remote_receipt.verify_files(report, remote_dir, actual_checkout,
candidate_sha256, 'podman', git_blob, 0, full_tree)` where git_blob reads exact
`git show COMMIT:PATH` bytes. Producer0 must be independently bound to the above
successful API job, not supplied for a failed/pending producer. This executes no
candidate and proves only original receipt consistency.

For native reruns follow the existing native-core workflow on this branch;
the complete Homebrew invocation and prerequisites are in
harness/homebrew_package.py and .github/workflows/native.yml. Use synthetic
fixtures only, matching native binaries and a fresh fixture; never rerun inside
retained unknown state. Keep original policy controls and require actual command0
before claiming install/test/remove. No merge/publication is needed or authorized.

See [the short review priorities](../../docs/control/PROGRESS_AUDIT.md) for the
remaining critical path. No gate waived; no Linux-only completion or full-product
ETA. Continued work remains authorized and the goal remains active.

Local update checks pass: original Homebrew ZIP digest/size and exact selected
members, actual checkout/full-tree equality, current relative links, JSON parsing,
and byte-for-byte semantic preservation of all80 contract gates and all other
contract fields except current progress. `git diff --check` passes. No runtime
code changed, so unchanged Go suites were not repeated for this status update.
