# ANV current status

Updated2026-12-03, phase173.

## Current 173: guarantee native stream-query buffer alignment

Actualb37 WindowsARM diagnostics identify the refusal at source attributes:
default-stream query errno998, while private/stat/size/close and all publication
write/sync/chmod/sync/close calls pass. Original logs and exact source/tree are
retained. The original buffer address was not captured, so its historical
misalignment is not claimed proven.

FILE_STREAM_INFORMATION requires eight-byte alignment. Replaced alignment-one
byte-array storage with an owned1024-byte uint64 array and bounded aliasing byte
view. Same handle, query class/size and every strict stream/attribute predicate
remain. Native controls require aligned source success and compare a deliberate
offset buffer; type layout/alias checks are mandatory. Review found no additional
defect; fresh native acceptance remains pending. [Evidence](../../harness/evidence/173-aligned-windows-stream-buffer.md).

Full product BLOCKED/all80 pending; goal ACTIVE. No native application approval,
launch or credential delivery is enabled. Same branch/draft PR #2; no merge,
publication or runner/account decision. No broader platform/VM/online claim.

Read [review brief](PROGRESS_AUDIT.md), [handoff](../../HANDOFF.md), and [completion contract](../../harness/COMPLETION_CONTRACT.json).
