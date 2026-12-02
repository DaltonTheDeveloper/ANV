# Fresh tool streaming awaits native qualification

Current source retains all parent/path/open/trust/permission/size/identity gates,
all four fresh tool hashes per validation and all caller/request/native checks.
Only discarded executable bytes during revalidation use a fixed64KiB stream.
Provisioning retains full bytes and original seccomp validation/copy. Actual
read errors or128MiB+1 bytes return no partial digest; EOF/empty/short semantics
remain compatible. No cache, parallel check, reduced sampling or deadline change.

Early review103 preceded implementation. Security review104 compares seven
unchanged provisioning/config/readiness/service functions and the single
validate call replacement. Independently generated exact-size hashlib goldens,
exact-cap error/EOF and finite zero-progress controls pass; scoped race2.052s.
The separate backend fixture review fixes/preserves an initial False/0.0 schema
counterexample. All32 strict driver controls pass, including missing/duplicate
PASS/row, skip/timeout, exact four roles, hashes/identities, bounds and scope flags.
The real native fixture is not run by those isolated controls.

Root local commands/results:

- `make verify GO=/workspace/scratch/toolchain/go/bin/go`: exit0,
  full race suite (guard33.641s), vet and build;104-local-verify.log.
- Selected stream/closed-boundary/service checks: exit0,1.562s;
 104-local-stream-tests.log. Actual service parity test skips without its fixture.
- Pure tests require exact128MiB-1/128MiB hashes and growth/max+1 refusal;
 no partial digest on n>0 read errors; no WriterTo bypass; same-inode content
 changes are freshly hashed. All three groups are mandatory in six-native CI.

Runnable portable checks:

```sh
go test -race -count=1 ./internal/guard -run 'TestServiceToolStreaming|TestPodmanLivePublicationFullBoundaryPreservation'
make verify
```

New actual TestPodmanToolFingerprintParity runs only on the protected selected
rootful native Linux service, with its own45s context/default60s driver cap.
For each of four fixed tools it compares original full bytes/profile metadata
to two fresh stream results, checks original seccomp copy, changes only a
synthetic expected digest to require refusal, restores and revalidates selection.
No installed tool is modified and no resource request is submitted. Strict
success row/PASS marker are required before its scoped capability is stored.

Existing backend-discovery.yml must then pass actual AMD64+ARM64 basic, two
scoped local faults and full prior lifecycle controls twice under unchanged
180/210 bounds; native.yml must pass all six core/build suites twice. Collect
source-pinned profiles/durations and artifacts before claiming improvement.
Full fault/crash/lost-reply/barrier/recovery/common Work and all80 product cells
remain pending. Goal ACTIVE; release BLOCKED; no merge/publication.
