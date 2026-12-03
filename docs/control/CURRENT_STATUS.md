# ANV current progress for review

Updated 2026-12-03 07:49 UTC. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active. Full v0.1 release blocked; no merge or publication authorized.

The latest product change is local Ctrl-P/Ctrl-Q abort for the experimental
Podman PTY workflow. All four actual native detach cases pass on Linux AMD64/
ARM64 with signed/legacy profiles. Normal interactive edit/test/manual patch,
post-run authority refusals and SIGTERM retained-refusal checks also pass in
that cohort. Six native Windows/macOS/Linux CLI/core targets and candidate
assembly pass. These passes have their recorded component scope; they do not
complete the cross-platform product.

Phase151 adds actual owned-terminal hangup checks. A lost terminal is reported
as unavailable with an incomplete captured prefix. The tests require joined
refusal/no patch and preserved pending state. Independent review caught and
fixed an impossible test diagnostic expectation before native execution. The
new four native hangup jobs are pending; production runtime bytes are unchanged.

There are real unresolved failures: source150 AMD64 publication-exec refuses
during container allocation before its intended fault cases, with zero completed
cases. Exact cause is unknown. All six finite/recovery jobs now pass;45 jobs finish43success/2failure, including
the required full-product failure. Older prelude/custody failures remain retained.
Full-product CI is deliberately red while any required gate is missing. There is
no recorded evidence here that explains prior UI usage-policy messages, so those
messages are not attributed to a specific cause.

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

Evidence/reproduction: [151 report](../../harness/evidence/151-terminal-hangup.md),
[handoff](../../HANDOFF.md), [completion contract](../../harness/COMPLETION_CONTRACT.json),
[release gate](../../RELEASE_GATE.json). All80 full-product aggregate gates remain
pending; their contract has not been narrowed to Linux.
