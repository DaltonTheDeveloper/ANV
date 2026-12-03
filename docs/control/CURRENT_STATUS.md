# ANV current progress for review

Updated2026-12-03. Same `feat/anv-v0.1-verification` branch, draft PR #2.
Goal ACTIVE; full cross-platform release BLOCKED. No merge/publication authorized.

Current160 adds explicit `migrate-many`: several dotenv originals enter one
encrypted generation, with all originals retained and excluded from signed
agent snapshots through rotation and backup recovery. Duplicate names/casefold
collisions refuse instead of inferring precedence. Single-original format stays
compatible. No rebind, native-app injection or backend authority is introduced.

Local full race/vet/45Python pass. Both bounded implementation reviews and exact
source hashes accompany the checkpoint. Fresh native Windows/macOS/Linux AMD64/
ARM64 CLI qualification remains pending. A local driver correctly refused building
a candidate from the dirty checkout; it did not reach new CLI cases or waive the
clean-build guard. [Command usage and limits](../design/MIGRATION.md).

Previous implementationa2e0ef8 finishes65 CI jobs:62success/3failure. All12 new
finite rejected-range cleanup cases pass on actual native AMD64/ARM64; original
ZIP/API size/hash/source/full-tree/strict receipt checks are retained. Configured
125/130/255 inputs do not independently attest each numeric guest status.
Two earlier lifecycle prerequisites fail (ARM service GET timeout, AMD retained
native process lifetime), before their intended finite cases. Causes unknown.
The third failure is the required full-product gate. No whole-cohort pass,
current160/native VM/WSL2/online or full active-cancellation claim follows.

For another ChatGPT/Codex: start with [160 implementation/review/checks](../../harness/evidence/160-multiple-originals.md),
[source159 native results and failures](../../harness/evidence/160-159-native-results.json),
[handoff](../../HANDOFF.md) and [release gate](../../RELEASE_GATE.json).
Prioritize the usable workflow, current native results and remaining integrations;
avoid duplicate CI/evidence-only replay that cannot unblock product work. All80
required gates stay mandatory; a Linux milestone cannot complete the product.

Remaining: migration rebind/exhaustive fault coverage, portable trusted app
injection, common public Docker/Podman and desktop VM/WSL2 paths, full cancellation/
unknown recovery, dependency installs/network policies, limited real Codex/Claude/
generic auth, full native attack matrix, final six-platform packages/reproduction
and final independent review. Runner/account choices remain deferred by the owner.
There is no defensible full-product completion date yet.
