# Forward provider protocol under implementation

Read early review093 and the deletion/barrier contract080 before joining these
records to actual operations. The metadata and internal forward controller are under qualification. The
controller separates actual allocation/transition/exec submission, retains the
original live session, and closes local handles on failure. It has no public
caller and performs no deletion, recovery, completion, Work, source, auth or online
admission. At46cf61e the separate basic same-journal probe passed twice on actual
Linux ARM64, but failed twice on AMD64 at the unchanged180s deadline. One failed
AMD64 run had a visible terminal ACK yet correctly returned failure after the
deadline. This is partial evidence098, never all-platform/provider qualification.
The full crash/lost-reply/fault matrix remains unimplemented. Complete release stays BLOCKED.

Fresh intent may be followed exactly once at sequence1 by provider-gates-begin.
This marker is an explicit protocol claim, never proof of actual dispatch. Legacy
parent-only and retrospective native-start histories cannot acquire this marker
later. Recovery never resumes forward operations. Every remove/absence/done
event is rejected in provider mode until separate barrier qualification.

Existing canonical records retain exact bytes. Only exec-create-ack can include
the omitted-empty execution_id field. It must be a canonical full ID bound by
the chain to the acknowledged CID. Reuse and overlap refuse; copied history
prevents an updated state from mutating prior metadata. New events distinguish
exec-create-begin/ack, exec-start-begin and exec-terminal-ack. A101 reply is never
terminal completion. Reserve all four records at exec-create-begin, plus the
existing five currently unusable future-cleanup slots. Keep128 records and all
existing ordinary/native/locator bounds. No command/value/output is serialized.

Actual integration must split volume/container POSTs and every exec mutation.
Publish begin with file/directory durability and exact prefix replay before
request bytes, then recheck independent binding/original custody. Publish ACK
only after error-free request-bound receipts and exact policy/native proof.
Capture original live Parent/locator before native start ACK and retain the same
original kernel session through exec, pause/unpause and frozen selected export.
Terminal exec ACK needs full bounded frames, joined finite pumps, exact terminal
ID/CID/config inspect and original custody/binding. No command result or export
may escape an ACK publication failure.

A centralized fail-stop state must suppress every further controller mutation,
including legacy/deferred remove. Close owned IO/data/session handles and retain
pending records. A successful connection close, expired context, API absence or
reopened prefix cannot prove old daemon action completion. No retry, adoption,
compensating pause/unpause/stop/delete, host action, service restart or fallback.
Any synthetic administrator teardown is separately labelled and cannot settle
unknown producer outcomes. Full provider trace/crash/lost-reply/late-exec/storage
fault tests on actual native Linux amd64+arm64 remain required before qualification.
Six native metadata tests do not replace these service results.

## Local publication under qualification

Early reviews099 allow only eight exec/pause/unpause events to use a separate
local durability path after successful native start. Allocation/native-start
publication, full current/native function bodies and the full request/result
validation call order remain unchanged. The local path checks the complete fresh
journal, independently recomputed binding and original held session on both sides
of unchanged append durability. It keeps no successful validation cache and adds
no deadline. Its process-local association binds the original writer/API/session,
data/lifetime/Parent handles, original locator/identity and acknowledged CID.
Recovered or legacy metadata cannot construct it. Export retains its full checks.

This reduces duplicate API policy snapshots around local fsync; it does not
preserve identical refusal sampling for a change visible only during those
removed duplicate snapshots. Full before-request and post-ACK result checks stay
mandatory. Local publication supplies durability, not current API authority,
continuous policy, action retirement or an atomic barrier. The AMD64 timing cause
is not measured; success under the original budgets still needs a native rerun.

Separate ownership remains after local eligibility is lost. Review100 reproduced
a substitution-cleanup defect in the first implementation: the original file
could remain open while a substituted file was closed. Corrected closeLocal
releases the exact captured handles and original journal, restores original
closed owner fields, and refuses repeated fallback cleanup. Synthetic substitution
tests are defensive internal ownership controls, not proof against a hostile host
or arbitrary memory writes. Full session.held behavior is unchanged.

Two new bounded native fixtures await execution: an injected local error after a
real file sync before exec-create, and an explicit fixture-administrator unpause
during pause-ACK directory publication. They require no usable result/export or
further producer IO, exact prefixes and separate administrator teardown using
only ordinary error-free receipts. They do not claim hardware power-loss/error
testing, all publication faults, crash/lost-reply coverage or cleanup authority.
Each uses its own unchanged180s context/210s process cap. Failed or unvalidated
fixtures retain the exact dedicated profile; no resource adoption by name.

At19da819 those two scoped fixtures and the basic forward trace pass twice on
actual ARM64; AMD64 still expires at180s with21records/pause pending before
either fault fixture executes. Evidence101 is partial, not provider qualification.
The next test-only CPU stack sample uses the same finite context/process limits
and fixed synthetic test selection. Collection is bounded/no-follow/nonblocking,
and diagnostic failure cannot suppress pending-profile retention or final reports.
No profile server, heap sampling or production hook is introduced.
