# Independent review: phase 193 online saved-intent driver

Verdict: no scoped blocker found in the frozen two-file driver delta. This is source/control integration review, not actual online-agent or full-product qualification.

Baseline HEAD: `392ae317cb1c05e750e56048f32f730195481c7e`. Frozen source snapshots: `/workspace/scratch/anv193-online-plan-driver-review-kkbe1fgg`. Both hashes matched the author freeze before and after review.

The remote real-agent route builds the same exact 14 arguments previously sent to agent-work. It now performs one static work-plan save, validates the exact lowercase digest-plus-LF, hashes a bounded single-link stable regular plan, rejects duplicate JSON fields and requires the closed version/kind/args tuple to match the intended remote call. Canonical encoding and dispatcher reentry are the separately reviewed command implementation's responsibility; this review does not claim an independent command-side audit.

The saved online kind is anv-online-reviewed-work-1. Its file is in a fresh private public-work-plans sibling directory outside project projections, keys, owner vault and private agent profile. It contains public paths/pins/intent, not referenced private-file bytes. The digest is checkpointed outside the plan before execution. The driver then invokes one work-run with that plan/digest, replacing the previous single direct online operation. A byte and identity/metadata resample after the operation refuses changed plan state.

The original 1200-second actual coding-command timeout, synthetic canary environment, private stream retention and strict expected subprocess status remain. No extra model invocation, guard transaction, work-plan-check, provider/reference read by the Python save helper or host application execution is added. The local explicit native-root direct route is unchanged; local online saved plans remain unsupported. Preparation returns before any saved-plan/agent action, leaving both new saved/used flags false.

The existing actual boundary/wrapper markers still precede real_codex_executed=true. File-only patch checks, original trusted test restoration, a fresh offline guarded retest, retained host-original checks and final developer-success predicates remain unchanged. The saved/used flags do not independently grant developer completion or release authority.

Executed only the newly added focused helper test: one PASS in 0.006 seconds. It uses a mocked static saver with deliberately absent referenced profile/project files, checks the exact save argv, verifies a public-plan positive, and refuses the wrong online domain or digest. It executes no ANV binary, provider/model, guard, daemon or application. No existing test suite, native run or historical artifact was replayed.

Actual real-agent/Linux/OpenSSH and other native owner qualification remain pending CI evidence and the separately identified limited test-account prerequisite. This review adds no product-completion claim.
