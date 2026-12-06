# Fresh macOS group refusal: exact facts and name-only correction

Only current run47272060732 at61513c6227bab68534fa614b218c5c7b81ba5108
was inspected. Both native jobs fail at checked_directory_groups' existing
allowlist, after20 successful root setup commands and before no-sudo/drop/Brew.
The previous clone correction reached cache/account setup. The previous kernel
oracle was NOT executed and has no fresh native qualification.

Original current setup checkpoints now establish:

- AMD64 job144836771488: directory GIDs [20,12,61,100]. Artifact15812615667,
  1569B, SHA2562e9df8a29fc3199544462ab33f5f05dee7554b5764adcf1588c849e5713d9e59.
- ARM64 job144836771081: directory GIDs [20,12,61,100,701]. Artifact15810599932,
  1571B, SHA2562c96c7d2fb2c6c8919824d39cd4fa133ddef687a5f9f1476c4b351ffce807b4b.

Both ZIPs pass API size/digest/two bounded regular members/complete EOF and the
selected checkpoint/20-command checks. Both name actual merge checkout
800b747e2cc6252ef3a9877b1a2ba8fd6691a3bb. No historical artifact was replayed.
Extracted current originals are anv187-mac-{amd64,arm64}-setup-{commands.jsonl,
pending.json} under scratch; local ZIP paths are in the parent tool history.

The original receipts do not name100/701. No numeric-ID exception or inferred
permission waiver is added. A diagnostic directory_group_records helper now
captures each bounded ID's native name, reverse name->GID, matched/unresolved/
mismatched state, and whether it already belongs to the existing policy. These
observations are saved before the SAME strict membership predicate. Unknown
memberships still refuse; sudo, actual kernel group checks, Ruby checks, private
prefix/ownership/cache protections and outer policy are unchanged.

One new test proves resolvable extra names are retained but do NOT qualify their
memberships, and covers missing/mismatched/malformed diagnostics. Full small
Homebrew package/group suite13 PASS0.033s; compilation/scoped diff check pass.
No macOS/root/native authority probe or package execution was run locally.

Security advised against admitting arbitrary directory groups from one denied
DAC read: group memberships can confer ACL/service/Authorization Services
authority too. Root requested name-only diagnostics to obtain exact role facts
from actual runners before a bounded correction. That instruction is followed.

native.yml currently has no workflow_dispatch inputs. Root may add a narrow
manual scope selecting its existing two macOS matrix rows; PR/default full six
remain mandatory and manual Mac scope must not qualify assembly/full product.
Existing package fixture needs matching-source native_core output, so a Mac-only
dispatch still needs those normal fresh native build/tests before packaging.

No commits, workflow, online transport or status documents changed by this agent.
Source freeze: anv187-mac-names-hashes.json. Independent tiny review pending.
