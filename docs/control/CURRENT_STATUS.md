# ANV current progress for review

Updated 2026-12-03 10:04 UTC. Branch `feat/anv-v0.1-verification`, draft PR #2.
Goal active. Full v0.1 release blocked; no merge or publication authorized.

The finite Podman owner edit/test/patch entry point is implemented. Its first
actual run completed ten paired direct/CLI cases, but all four combined shards
hit the existing900second aggregate limit. Full normal qualification remains
pending. Phase154 separates direct and CLI qualification, keeping all16+16 cases,
both recoveries and the same deadline; no checks or cases are waived.

Four actual finite SIGTERM cases are now implemented for both architectures and
signing modes. They require an exact live guest and a post-write marker, close
observer handles before signalling the original CLI, then require real empty
stdout EOF, stderr EOF, no patch/result and strict original native pending-state
retention. Production runtime is unchanged. This does not implement full active
cancellation cleanup. New native normal/cancellation results are pending.

Local race/vet/37Python and both bounded independent reviews pass. A confirmed
CLI-test journal-path issue is fixed. The new optimized-entry guard is additional
hardening; the old transitive guard already rejected fresh optimized imports.

Previous153CI finishes43/49 jobs passing: all six native CLI/core targets and
assembly, both Docker workflows/baselines/publication jobs pass;19/20PTY passes.
Failures are the required full-product gate, four finite aggregate deadlines,
and an ARM64 signer-case refusal before READY with unknown cause. Original failed
archives and partial results are retained. Earlier unknown failures stay separate.
[Finite usage](../FINITE_PODMAN_WORKFLOW.md) explains the implemented path and limits.

Full-product CI stays red while required gates are missing. There is no recorded
evidence here that explains prior UI usage-policy messages; no cause is invented.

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

Evidence/reproduction: [154 report](../../harness/evidence/154-finite-owner-cancellation.md),
[handoff](../../HANDOFF.md), [completion contract](../../harness/COMPLETION_CONTRACT.json),
[release gate](../../RELEASE_GATE.json). All80 full-product aggregate gates remain
pending; their contract has not been narrowed to Linux.
