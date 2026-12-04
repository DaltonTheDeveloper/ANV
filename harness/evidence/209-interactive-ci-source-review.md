# Interactive CI and source-registration review

No scoped blocker in the frozen four-file delta compared with HEAD `ef2668c932e3ff7775712c662abb735b73293a8d`. Review covers workflow routing/commands and source registration; launcher propagation and the interactive helper implementation are separately owned.

`run_interactive_codex` is a typed boolean defaulting false. For manual interactive selection, the first online-policy step requires exact real-run=true, limited-account-attested=true and preflight=false before checkout/build/network/provider work. The real job retains its policy dependency and attestation condition. Worker-only mode skips online-policy, excludes the real job and overrides all mode flags. Interactive selection also excludes the ordinary reviewed/remote matrices, so an invalid selection cannot silently run those instead. Permissions, secrets, timeouts, existing job conditions and all unrelated steps remain unchanged.

The ordinary-owner real step passes the boolean through a quoted environment variable and a closed case. False produces the byte-equivalent finite invocation; true appends only `--interactive`. Other values refuse. Eight inert controls checked exact argv with a spaced temporary-directory value and rejected empty, case-changed, newline, semicolon, command-substitution-shaped and option-shaped scalars. Separately, 125 exact-test controls accepted only the real=true/attested=true/preflight=false tuple and produced no streams. A 96-case truth table covered all five mode flags across dispatch, PR and push, including mixed worker/interactive/preflight flags; routing matched the stated contract. These hostile-scalar controls exercise shell refusal; GitHub's typed boolean input remains the admission domain.

Duplicate-key-checked YAML comparison and exact registrar text comparisons found only the declared deltas. `SOURCE_PATHS` adds both interactive files and both existing worker-installer files. The closure test seeds reach those modules and their local imports; the focused closure test passed without running historical proof tests. Verify adds only the interactive helper suite; its pre-existing worker-installer suite remains present. Root separately reported all twelve integrity tests passing; they were not redundantly replayed here.

Frozen SHA256 values:

- `.github/workflows/reviewed-workspace.yml`: `a17273719f682792965e088ae3f438d52c33c7ba000d2e4b9f3e2592f4ecb86c`
- `harness/completion.py`: `513a45bdb20a7563dcd4298b282d4d35ed8701c0d6754e4580b9989a84ab35f3`
- `harness/test_completion.py`: `9c89ec3d1a3a22041532083d12c049e34ff7b0f4273f8efd2440607d7222155d`
- `.github/workflows/verify.yml`: `e6eb633cb37283ac4fe283467d86a2737e38372c8ad3efc5fac360530fd206ef`

Manifest/truth table: `anv-interactive-ci-registrar-review.hashes.json`, SHA256 `6d0bea765db976110b7e08ad321a7f4a37891f101b6c08e8f0caf53a297ddc76`. No source edits, native execution, artifacts, provider credentials or actual model were used. This review grants no native PTY or full-product qualification.
