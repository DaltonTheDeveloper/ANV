# Fresh targeted Podman results

Run [47611197419](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47611197419), attempt 1, workflow_dispatch on feat/anv-v0.1-verification, completed SUCCESS at source 652cae1d831e4dbb6d187faae90647e8bf9432f2. Job APIs independently identify 145961214202 (AMD64 legacy) and 145961214189 (ARM64 remote-signed) as SUCCESS. Both relevant execution and artifact upload steps succeeded.

Only the two new artifact archives were fetched. Their exact byte lengths and SHA-256 matched API metadata, whose workflow_run source/run bindings also match:

- 15972236641, podman-finite-work-amd64-legacy: 242863 bytes; 24ab5ed6a03cb4779aff70372dccaca22633e1d9b5be0c8a11a5bbd280bb00ca.
- 15972185705, podman-finite-work-arm64-remote-signed: 225066 bytes; fe12f896001eb78c1795c9a24bb4e3eadbb2f6590a5ebe9e62ada74a582887a3.

Only discovery.json and the ARM64 remote/remote-work.json plus remote-checkpoint.json were read from their ZIP entries, once each. Selected local projections were then validated; no archived source chunks, binaries, SDK, private streams or other archived trees were inspected or replayed. No workflow/runtime dispatch was performed.

AMD64 legacy reports 4/4 cases: false-full(status0), false-stream-failure(7), false-all-deleted(0), false-noop(0). Every case reports success=true/error=false, exact_resource_sets_restored=true, manual_patch_tree_verified=true and source_retained=true. This is the legacy internal finite normal Work component; finite_owner_cli_used=false and public_work_admitted=false. It does not qualify PTY, active cancellation cleanup, unspent-seal recovery or full product.

ARM64 remote-signed reports 5/5 cases: wrong-binding owner1/no state allocation; source-free-check owner0/one transaction; bad-local-plan owner1/no allocation; full owner0/verified guest0; exit7 owner1/verified guest7. All five report resources restored. Full and exit7 report manual patch replay and unchanged originals. The final receipt reports same client/worker binary (its digest equals peer metadata), unchanged owner stdin, real process/protocol join, fixture configuration removed after join, checked finite evidence publication, pending=false. The progress checkpoint is stage complete but retains qualification_pass=false; it is not promoted instead of the final receipt.

The synthetic loopback fixed-worker SSH peer reports 4 connections, 4 authenticated/exec-accepted/completed, 0 rejected requests and 0 active; worker exits [1,0,0,0]. All four owned outcomes report normal exit and complete IO, no forced join and no context cancellation. This is the existing Go synthetic peer scope, not OpenSSH, VM or a new platform/agent acceptance claim.

Both outer discovery receipts report qualification_pass=true, rootful_not_rootless=true, production_backend_enabled=false, full_product_completion=false. All 19 listed outer required-capability facts are true, including exact_fixture_cleanup. The newly successful selected normal paths therefore have source-bound current component evidence and normal resource restoration/outer fixture cleanup; this does not grant recovery after cancellation, daemon loss or unknown state.

Only diagnostics changed for this followup. Current success does not identify the earlier intermittent failure cause and is not evidence of a product fix. The other 22 matrix scenarios were not revalidated. Provider/model, general recovery, PTY, VM/no-share, rejected terminal statuses 125–255, native-host application execution and aggregate completion remain outside this result.

Closed public summary: public-summary.json, SHA-256 b4adbe0ea58a0d0cca254d1c5606db03be02b193474211bfb3017388e3fa4d7e. It includes API-bound job/artifact identities, exact selected member sizes/digests, case statuses and public cleanup/peer facts, with all broader authority/cause/fix claims false. API bindings and selected raw public-member copies remain local adjacent; do not republish archive contents.
