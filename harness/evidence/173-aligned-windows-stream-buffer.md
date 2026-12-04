# 173: align the Windows native stream query buffer

Pulled before edits; required AGENTS/handoff/report/gate read; mandatory contract
updated first. Same branch/draft PR #2. Goal ACTIVE; full product BLOCKED/all80
pending. No merge/publication/account/runner decision.

## Actual observation and inference limit

Originalb37 WindowsARM native diagnostics report Stage `source attributes` and
same-handle default-stream query errno998 (ERROR_NOACCESS). File information,
private/stat/exact-size28 and close pass; the executable/manifest write, data sync,
read-only mode, mode sync and close calls also pass. Original decoded API job log
and Go stdout are retained in [the observation](173-172-windows-observation.json).
Actual checkoute0a218a4f9e202bf0f3aeb32e9c1ef7bffa7f9a7 has the same full Git tree
as sourceb37f22e47fdf2069f091cde112b7abfab72eea9d.

The old byte array declared alignment one. Its actual address was not captured,
so the captured historical cause is not proven to be misalignment. Errno998
identifies the failed API call, not every possible cause of that error. No
successful Windows bundle, native application execution or whole-backend proof
follows from these diagnostics.

## Change and preserved boundary

Microsoft documents that [FILE_STREAM_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_stream_information)
“must be aligned on a LONGLONG (8-byte) boundary.” The native stream query used
byte-array storage without that guarantee. It now owns128 uint64 values (1024
bytes) and creates a bounded aliasing byte view. The supported Windows targets
are64-bit; the array supplies alignment8 and its alias stays inside the same
pointer-free object. The synchronous native call retains its typed output pointer
through Go1.27.4's syscall keepalive semantics; later reads also retain liveness.

The exact handle, FileStreamInfo class,1024-byte size, native errno rejection,
one default stream/no ADS, exact name/size and unsupported-attribute checks are
unchanged. No path-based lookup, fallback, retry, relaxed metadata, secret read,
application launch, new privileges or recovery grant is added.

The native Windows control uses the same aligned storage, requires address-mod8
zero, and adds type-size/alignment/alias checks plus a fixed-file paired query
with deliberately offset and aligned buffers. A tolerated offset is reported;
if it refuses, only the known ERROR_NOACCESS class is accepted. Aligned query
and original attributes positive are always required. Existing source, executable
and manifest ADS negatives, read-only publication and bundle positives remain.

## Review and verification

[Bounded three-source review](173-backend-review.md) finds no additional defect.
It checked ABI/layout, alias bounds/lifetime, same-handle policy and original
observation scope. No tests/native/provider operations were run by the reviewer.
The report and exact source/reference hashes are retained with the artifact index.

Local full Go race suite passes with unchanged compiled Linux packages cached;
vet exits0;72 Python tests PASS11.239s. Both WindowsAMD64/ARM64 test binaries
cross-compile. None of these execute the changed Windows API code. Fresh actual
Windows layout/query and complete bundle positives are pending. Ordinary
completion still validates truthful progress; require-complete refuses all80
unfinished gates. Diff/links/source/artifact hashes are checked.

No native application approval, execution or credential delivery is implemented.
All native/VM/WSL2/backend/online/fault/package/repro/final-review requirements
remain mandatory; runner/account choices stay deferred.
