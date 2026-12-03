# ANV current progress for review

Updated 2026-12-03 08:41 UTC. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active. Full v0.1 release blocked; no merge or publication authorized.

The latest product change is a finite Podman owner edit/test/patch entry point:
explicit profile/private-state work-changes and signed project-work-changes now
reuse the verified normal finite lifecycle. Guest stdin is empty; owner stdin is
not consumed. Captured output is returned after normal cleanup, then unchanged
owner checks gate the review patch. Output is untrusted and may precede a later
plan/signer refusal. Verified guest7 retains a valid patch while ANV exits1.

The feature is implemented and locally tested/reviewed; new actual CLI acceptance
is pending. Sixteen canonical-CLI normal cases were added alongside the original
sixteen direct finite cases and two recovery cases, checking guest EOF while an
unused owner pipe stays open, captured bytes, exact patch/native journal/originals
and resources. Native finite cancellation/unknown/authority coverage remains
unqualified. [Usage and limits](../FINITE_PODMAN_WORKFLOW.md).

The prior source152 CI finishes47/49 jobs passing: all six native CLI/core targets
and assembly,20PodmanPTY jobs,6finite/recovery jobs and4publication jobs pass.
Failures are the required full-product gate and an ARM64 managed baseline's old
forward command124 at exec-create-begin with no ACK; exact cause is unknown. Its
paired unmanaged PASS and managed FAIL are both retained. Earlier failures stay
separately recorded; later passes do not explain them. The local hangup ordering
repair now passes hosted native core. This does not qualify the new153 CLI path.

Full-product CI remains red while required gates are missing. There is no recorded
evidence here that explains prior UI usage-policy messages, so those messages
are not attributed to a specific cause.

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

Evidence/reproduction: [153 report](../../harness/evidence/153-finite-owner-workflow.md),
[handoff](../../HANDOFF.md), [completion contract](../../harness/COMPLETION_CONTRACT.json),
[release gate](../../RELEASE_GATE.json). All80 full-product aggregate gates remain
pending; their contract has not been narrowed to Linux.
