# Forward provider protocol under implementation

Read early review093 and the deletion/barrier contract080 before joining these
records to actual operations. The metadata and internal forward controller are under qualification. The
controller separates actual allocation/transition/exec submission, retains the
original live session, and closes local handles on failure. It has no public
caller and performs no deletion, recovery, completion, Work, source, auth or online
admission. A basic same-journal native request-order probe is implemented but has not run.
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
