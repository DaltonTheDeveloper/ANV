# Bounded macOS group-name diagnostics review

Baseline `2a2298ed5cce07eda7a183175edfb5f9161a2384`. Read-only review of the helper/test delta and unchanged driver hash in the adjacent manifest; snapshot `/workspace/scratch/anv-security-mac-names-huu9lcbt`. No native macOS, directory/account, privilege, Homebrew or network operations.

**Verdict:** no scoped blocker; this is name-only diagnosis, not unknown-group admission. Bounded integer GIDs and bounded plain group names are recorded with reverse lookup/status and existing-policy membership before the original group predicate runs. Missing/mismatched/unsupported records convey no authority. Unknown GIDs100/701 still refuse. Names in the mock test are synthetic examples, not newly observed native identities.

AST checks confirm checked_directory_groups, darwin_kernel_groups, require_unprivileged, load_context and copy_cache are unchanged. The driver, root sudo checks, actual kernel staff-only requirement, allowed group set, outer policy and failure semantics are unchanged.

Focused isolated command: `python3 -m unittest -v test_homebrew_package.HomebrewFixtureGroupTests.test_directory_diagnostics_record_names_without_qualifying_extra_memberships`. PASS1 test in0.001s: metadata for100/701 is recorded but admission still refuses, including unresolved/mismatched/malformed diagnostic controls. Log `names-control.log`. No full suite replay or native qualification claimed.

Fresh native results must supply actual role names; neither historical failures nor this diagnostic addition establish Mac package success or authorize a broader group policy.
