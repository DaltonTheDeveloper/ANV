# Actual diagnostic source da935b5

All six native core/build CI jobs and both assemblies pass on push and PR.
Docker/source/contract checks pass twice; both full-product checks still refuse
all80 unfinished requirements. This is not full-product qualification.

Six selected ZIPs are digest verified in102-da935b5-partial-results.json: four
actual backend bundles and two Windows native bundles. Their reports match the
tested push/PR Git tree. Raw PR commit bytes preserve the exact OID/tree evidence
for offline inspection. No downloaded executable is run and no full12-ZIP/six
binary reproducibility refresh is claimed here.

Both ARM64 probes and AMD64 push pass the basic24-record/11POST/3-command forward
trace plus both scoped sync/phase native refusal probes. AMD64 PR still expires
at180s with23published records/unpause pending. The unchanged old18-check,
14-command lifecycle passes on all four. This variability rules out treating one
positive AMD64 run as complete qualification. Initial failures remain failures.

The two downloaded Windows native reports contain all six corrected ownership
subcases: File.Read returns the strict closed-file error while Stat reports an
OS error that does not match os.ErrClosed. This confirms the test correction's
runtime basis. Other platforms' full CI statuses are recorded separately; these
two ZIPs do not prove all native artifact bytes/reproduction.

All four Go CPU profiles match each report's bounded size/hash metadata and
come from the same synthetic source-free basic fixture. Samples are diagnostics,
not provider authority. The AMD64 PR sample spans180.05s wall/219.30s sampled CPU
across threads: serviceToolFingerprint80.10% cumulative, io.ReadAll38.02%
cumulative, SHA block41.97% flat, memory clearing19.84% flat and copying6.52% flat.
Cumulative paths overlap; these cannot be added or subtracted to predict wall
savings. ARM64 PR shows75.94% cumulative fingerprinting and28.69% ReadAll.

Reproduce the profile summaries without executing the downloaded test binary:

```sh
go tool pprof -top harness/evidence/102-profile-amd64-pr.pprof
go tool pprof -top -cum harness/evidence/102-profile-amd64-pr.pprof
```

The profiles support measuring a fresh streaming-hash change that removes large
byte-slice retention/copying while retaining mandatory SHA and every trust check.
They do not qualify the new stream path or promise savings. Early design103,
bounded implementation/fixture review104 and new native runs remain separate.
No barrier, recovery, deletion or public Podman Work authority is added.
