# ANV current progress for review

Updated 2026-12-03 08:00 UTC. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active. Full v0.1 release blocked; no merge or publication authorized.

The latest product change is local Ctrl-P/Ctrl-Q abort for the experimental
Podman PTY workflow. All four actual native detach cases pass on Linux AMD64/
ARM64 with signed/legacy profiles. Normal interactive edit/test/manual patch,
post-run authority refusals and SIGTERM retained-refusal checks also pass in
that cohort. Six native Windows/macOS/Linux CLI/core targets and candidate
assembly pass. These passes have their recorded component scope; they do not
complete the cross-platform product.

Phase151's four actual Podman hangup cases now pass on both architectures. They
require joined refusal/no patch and preserved pending state while explicitly
recording a lost terminal as unavailable with incomplete capture.

A native Linux AMD64 core job failed the local hangup primitive, blocking candidate
assembly. Local repetitions exposed an ordering race: input refusal can precede
actual terminal loss. Phase152 requires original-descriptor EIO before checking
restoration failure; final1000 repetitions and focused race checks pass. Runtime
bytes are unchanged. Independent review findings are fixed; revised hosted core
proof is pending. A separate ARM64 signed-authority job refused during an older
lifecycle prerequisite because its observed native process exited; cause unknown.
19/20 Podman PTY jobs and all four publication jobs pass; three finite/recovery
jobs are still running at the recorded snapshot. Earlier publication/
prelude/custody failures remain retained and are not explained by later passes.

Full-product CI stays red while required gates are missing. There is no recorded
evidence here that explains prior UI usage-policy messages, so those messages are
not attributed to a specific cause.

The main schedule risk is the amount of required workflow still unfinished.
Repeated component verification does not substitute for shipping these paths:

1. Qualified active cancellation/recovery and usable public Podman workflow.
2. Docker/Podman native VM paths on macOS/Windows and actual WSL2 equivalence.
3. Portable trusted-app environment injection, dependency installation and
   explicit network policies with separately limited real agent authentication.
4. Actual online Codex/Claude/generic positive/negative acceptance; final six
   installers/packages, reproducibility, documentation and independent review.

To speed review, start with concrete workflow gaps and failed native traces.
Reuse passed checks unless source changes or a failure justify repeating them;
keep progress reporting concise and focus implementation on a complete usable
workflow. Runner/account selection remains deferred by the owner. No defensible
full-product completion date is available yet.

Evidence/reproduction: [152 report](../../harness/evidence/152-workflow-progress.md),
[handoff](../../HANDOFF.md), [completion contract](../../harness/COMPLETION_CONTRACT.json),
[release gate](../../RELEASE_GATE.json). All80 full-product aggregate gates remain
pending; their contract has not been narrowed to Linux.
