# Native partial results and test-only follow-up

Actual source19da819 has two ARM64 basic-forward positives115.77/115.98s and both
new local-publication refusal probes twice. Both AMD64 forward tests still
expire at180s at21records/pause pending, before fault probes. The prior18-check,
14-command lifecycle passes on all four. Digest-verified source-bound ZIP results,
raw reports and incomplete diagnostics are in101-19da819-backend-partial-results.
These are partial results, not all-platform/provider qualification or CPU attribution.

All four Linux/macOS native core jobs pass twice. The four Windows jobs fail only
the six cases of the new ownership-test group. The original assertion requires
Stat errors to map to os.ErrClosed, an inappropriate Windows assumption. Its
generic failure string contains no actual OS error and does not diagnose a leak.
Exact decoded logs/test output/job identities are retained in101-initial-windows.
The six-target assemblies are skipped. Docker/source/contract regressions pass;
both full-product checks still reject80 unfinished requirements. Local19da819
native driver passes all50commands/two clean builds; no full12-ZIP proof is claimed.

The test-only correction preserves strict ownership: open empty file must return
zero bytes/EOF with a nonempty buffer, closed original file must return zero
bytes/os.ErrClosed through File.Read, all original capabilities must close, and
all foreign/repeated cleanup controls must pass. Stat remains a diagnostic.
Review101 records the exact Go1.27.4 Windows/poll source basis and focused race
control. Current actual Windows rerun remains required; old failed runs stay failed.

The next source adds only a synthetic basic-fixture CPU stack sampler and the
test correction. Product guard source remains byte-identical to19da819. The
sampler is the standard Go test flag, not a server or product hook; same180s
context and210s process cap. No credentials/project inputs are selected. CPU
sample contents are diagnostic, never provider authority or result approval.

Review found/fixed the initial optional collector's uncaught IO error before
finally retention and stat-size/unbounded-read issue. The corrected collector
uses no-follow/nonblocking open, regular-file check, one bounded read4MiB+1,
and size/hash from the same accepted bytes. OSError/ValueError records a type and
continues existing pending retention, teardown and report publication. This
neither changes producer failure behavior nor authorizes unknown cleanup.
The intermediate wrapper-failure FD leak is also fixed: raw descriptor ownership
now has an explicit finally close before optional error handling. All11 extracted
collector/refusal controls reach retention and leave zero leaked descriptors.
The full follow-up local race/vet/build passes (guard35.567s); prior9 and new30
validator rejections pass. Native rerun and actual CPU attribution remain pending.

After the next native run, inspect only the digest-verified synthetic profile:

```sh
go tool pprof -top path/to/backend-managed-out/forward-cpu.pprof
```

The local sampler-format check uses the synthetic net.Pipe trace unit only. It
proves the Go flag writes a parseable profile, not actual native performance.
Full forward fault/crash/lost-reply/late-action/barrier/recovery/common Work and
all80 full-product requirements remain open. Goal ACTIVE; release BLOCKED.
