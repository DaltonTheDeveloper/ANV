# Forward controller: under-qualification checkpoint

The full product remains BLOCKED with80 mandatory cells pending. Goal ACTIVE.
Last fully verified API component source is5a7e45e (091/092); this increment is
not a qualified provider, barrier, recovery or Work path. No public entry point
consumes the internal controller.

Local make verify passes: completion-contract validation reports80/80 unfinished,
all-package race tests pass (guard29.433s), vet and build pass. Local synthetic
provider/controller groups pass; exact output and operative source hashes are
in095-local-verification.json and095-local-verify.log. New tests require
immutable journaled mode to refuse legacy create/transition/exec/export/remove,
including acknowledged flags, and close to cancel before waiting for its owner.
The basic same-journal wire/durability prototype fixture is implemented, including
separate test-only normal-ACK administrator teardown, but has not run on a native
service. Full crash/lost-reply/fault matrices remain unimplemented.

Early review093 sets the complete per-request contract. Independent model review094
covers exactly model/store/model-tests, including pinned old-native/legacy bytes,
all11 recovered prefixes, failed-return inert claims, four-slot reservation,
reused execution IDs and six-target compilation. Its source hashes match. Wiring review095 is a separate scope; these tests are not native execution.

The basic actual fixture and strict Python evidence checker are committed under
qualification so CI and a separate test-only fixture/harness review can proceed
in parallel. No native result is yet claimed.

Required next: actual same-journal/TX/CID/volume wire/event ordering on controlled
rootful Linux amd64+arm64; original retained session across start/exec/pause/export;
all begin/ACK durability and post-publication state/custody faults; own-process
death boundaries; lost/delayed create, exec and pause replies; incomplete/long-lived
exec and subprocess refusal; zero replacement/export/compensating or deferred
controller cleanup after failure. Explicit administrator fixture operations must
be recorded separately and never turn an unknown producer into completion.

Review found a pause/unpause post-publication consistency gap: current() accepted
a supported API state while only checking held identity. The corrected path
requires a full native frozen/running check after ACK publication; container ACK
return also requires exact created-state snapshots before/after publication.
Review also found that new-provider preflight inherited a numeric-only legacy404
check. New-provider-only strict typed volume/generated-name absence now rejects
unqualified envelopes and MIME, preserving existing exact-CID observer routes.
An actual phase-change-during-publication and malformed404 regression is pending.

The controller has no removal/completion method. Its backend's immutable mode
rejects legacy fallback. A valid marker/native locator or loaded prefix cannot
settle an old request or authorize action. Separate barrier/quiescence gates080
remain mandatory before recovery/cleanup/common Work. All VM/WSL2/portable app/PTY/
full text/dependencies/network/limited real online-agent/package/final-review gates
also remain mandatory. No merge or publication is authorized.
