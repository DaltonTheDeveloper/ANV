# 119 independent early reviewed-text-changes design review

Baseline `8d9f6d731e4240fd1277055c197652a2fa6609b0`; proposal only in `docs/design/REVIEWED_TEXT_CHANGES.md`. Production files were read only. No implementation, delegation, daemon, network, privilege or broad suite was run. Synthetic Git controls used only fresh disposable repositories under `/workspace/scratch/anv-security-119-git-empty-d3mdyejs`. Existing114/116 reports and native evidence remain separate.

## Conclusion and necessary design decisions

The distinct owner-reviewed plan plus a complete frozen archive is a sound direction for adding text creates/deletes without giving the agent host write authority. The following are precise implementation conditions, not findings against unimplemented product code.

1. **Bind exact authority and distinguish source absence.** Canonical plan bytes must bind the independently supplied exact snapshot digest and version, sorted unique create paths, and delete permissions that are a subset of selected existing paths. The selected baseline plus creates is the128-path union; delete permissions do not count as extra files. No path may occur in both roles, `.anv` cannot be created/deleted, and plan/snapshot bytes must be independently reloaded and checked against the owner's retained digests before publication. Signed project mode must still verify V2 against the separately supplied owner key; do not describe the public plan as signed by that projection. Absence from a selected snapshot is not evidence that the owner's unselected source path is absent. A create is new relative to that selected baseline; the manual-review artifact must not claim it inspected all host source or authorize replacing an existing unselected target.

2. **Use presence, not byte length, and a portable path trie.** Empty and nil-valued byte slices in an existing map key are present empty files; absence is a missing key. An all-authorized-deleted baseline yields a valid empty result, without falling into the legacy Patch len-equality rule. Optional creates remain optional, unauthorized omissions reject the entire result, and unexpected output keys never gain authority. Validate every path component and implicit directory node: `Src/a` plus `src/b` conflicts even though lowercasing whole paths produces different strings; `a` plus `A/b` is a file/directory conflict. Bound component bytes as well as total depth/path; reject Windows device bases including extensions, trailing dots/spaces and reserved manifest/attestation aliases. Apply these stricter constraints in the new mode without silently reinterpreting accepted V1/V2 formats.

3. **Make complete archive semantics explicit.** Require successful exact original-CID `cp CID:/work/. -`, a bounded subcontext, bounded capture with cap+1 refusal, actual command completion/EOF, strict physical footer/padding and full logical traversal before interpreting any absence. Use a single explicitly qualified root spelling, then resolve each one-shot local PAX extension into its following canonical member before duplicate/type/parent checks. Count physical extension headers and all scratch payload against global budgets; do not let logical EOF hide trailing data, a second archive, an unconsumed PAX or omitted physical entries. Check checksums, octal size/overflow/format, zero padding, duplicate/unknown PAX keys and closed timestamp grammar. A PAX path override has to resolve consistently under the approved format rules; it cannot create two spellings of the same member or leak into the next member.

   Present candidates need explicit ordinary-directory ancestors in the complete logical tree. For an absent candidate, any present link, special or file ancestor still refuses, even if deletion is permitted; an actually missing ancestor subtree may establish absence. Candidate directories, hardlinks, symlinks and specials refuse. Unselected entries are consumed boundedly without extraction/following and never exported. Define their admitted type set explicitly, marking links/specials as non-directory nodes. Hidden scratch/cache names cannot be rejected by blindly applying the candidate-name allowlist to the whole archive. Likewise the undeclared-creation negative must mean exclusion/refusal of unauthorized *output authority*, not rejection of every ordinary new scratch/cache member; otherwise the promised HOME/TMPDIR/cache behavior contradicts the design.

4. **Resolve empty deletion with an honest fixed mode convention.** Recommended minimal policy: define plan version1 as authorizing deletion by selected path plus exact baseline bytes, with a canonical100644 text-diff convention for Git syntax. This mode is a declared artifact convention, not an observed or verified original executable bit. Use Git extended `deleted file mode 100644` (and a normal Git empty-blob index line if desired); empty creation uses `new file mode 100644`. Do not derive an alleged original mode from the0400 security mode of the copied snapshot. Do not claim Git enforces the expected mode. If policy actually forbids deleting an originally executable file, current V1/V2 content-only manifests cannot enforce that; separately owner-attested native mode metadata would be necessary before making that claim. Manual review, no host application, and the explicit mode limitation are essential to this minimal representation.

5. **Keep the result and failure gates separate from authority.** Only validated candidate bytes feed the new patch routine. Freeze must cover the whole original container throughout capture. No helper mount/container, live-path fallback, failed-cp deletion inference, original dotenv reads or new environment/auth/network inputs are needed. Retain the exact backend/journal cleanup and restoration ordering; any command, framing, traversal, text/size, plan/baseline revalidation, cleanup or context failure returns no usable result. A nonzero stream agent exit may still produce its validated review patch under the existing rule; nonzero PTY client status continues to refuse. A final complete archive is an export snapshot, not a provider action barrier or guest-completion receipt.

## Git experiment: facts supporting the mode recommendation

Git2.56.1 on this local Linux host, independently initialized synthetic repositories with hooks disabled and global/system Git configuration excluded:

| Empty-deletion representation | Empty100644 | Empty100755 |
| --- | --- | --- |
| Only diff/old/new path headers | rejected | rejected |
| Same plus zero-line hunk | rejected as corrupt | rejected as corrupt |
| `deleted file mode 100644` alone | applies, file absent | warning, applies, file absent |
| Same plus empty-blob index line | applies, file absent | warning, applies, file absent |
| Index plus old/new path headers, no mode/hunk | rejected | rejected |

Both `git apply --check` and `git apply --check --index` return0 with only a warning on an executable empty target. Therefore neither is a mode-identity gate. Separate text and NUL-containing nonempty targets reject the empty-removal patch and remain present, with/without the empty-blob index line. Exact patches, commands' results and target-presence observations are preserved in `results.json` and `nonempty-controls.json` at the Git-control path above. These are14 local cases, not six-native Git interoperability proof.

## Required implementation/actual fixture matrix

Portable unit/core controls must cover: every canonical/unknown/duplicate/null/version/digest error; wrong/changed plan and snapshot; union count/byte/depth bounds; per-component aliases and reserved names; optional and empty creates; present-empty versus absent; edit-to-empty versus deletion; unauthorized omission; all selected files deleted; output-only extra paths; `.anv` literal/create/delete refusal; exact no-change output; and legacy command/schema refusal preservation.

Archive tests need positive actual Docker full-root archives with nested files, empty files, approved local PAX and ordinary bounded caches. Independent negatives must remove/truncate/corrupt headers, bodies, footer/padding or final stdout, return nonzero after a plausible archive, exceed every cap, inject duplicate/PAX aliases and dangling extensions, replace candidate/ancestor types, and exercise a missing whole parent subtree. Require genuine whole-walk success; qualify actual unreadable/error behavior rather than treating physical TAR validity alone as proof that a trusted daemon enumerated everything. Unselected binary/cache bytes should not become exported candidates or be mistaken for a candidate's text failure.

Actual amd64/arm64 Docker stream+PTY workflows should create/edit/delete, including nested/empty operations, retain originals, apply only into an independently prepared synthetic Git tree, and compare the entire expected tree afterward. Include a conflicting existing unselected host target and wrong executable-mode target so documented limitations remain nonvacuous. Cancellation/restoration/cleanup and old existing-file tests remain mandatory. Six actual native core runs must cover the new plan/patch rules; cross-compilation and this local Git experiment do not qualify another OS or backend. No release gate should pass merely because this design report exists.

## Exact reviewed source hashes

| File | SHA256 |
| --- | --- |
| `docs/design/REVIEWED_TEXT_CHANGES.md` | `0de6c0229080824d4aecf47be1b31c67c986d3672f3d63ed23b69a99d6cc8281` |
| `internal/stage/stage.go` | `933f221fed9fc2c7560d946cb7fbdecd40d048f40cd07ec44cfac6124015dbf4` |
| `internal/guard/work.go` | `7c5001bd6979252d12ab00369245d2d48469fc8d3fde79fa5b4a8427ec4b363a` |
| `internal/guard/archive_framing.go` | `26a8395c3e3361f805322efb3d49a9616a96681c8605fdb6b6407b7459c14269` |
| `cmd/anv/main.go` | `6bc8af3a9fe46e7f0f3f354eeb9d419c01b5244a62fb06d2e426a2cdb1d8da87` |
| `internal/vault/projection.go` | `d28e8b86d57fc2d4ed856281994ea5438e5c5398efa13931e0320410e667d68c` |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `RELEASE_GATE.json` | `9aa8d761ce610ce4a1a1dfe183e0a527c780bcea48caa158fdaca8d5959bf8a6` |

Full source/control hash manifest: `/workspace/scratch/anv-security-119-reviewed-text-design-8d9f6d7.hashes.json`.
