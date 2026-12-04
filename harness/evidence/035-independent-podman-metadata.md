# ANV Podman metadata correctness review

2026-12-02. Requested baseline4939ef5; final verified source
`885ac4b7301bb06c3e3905329ee07c4d10c18e0e` (parser plus two reviewed harness fixes).
Independent read-only production review. No product edits/commits/pushes,
network or daemon execution by this reviewer. Only stored synthetic031 captures,
isolated Go/Python tests and static driver inspection were used.

Scope: internal/guard/podman_profile.go and its tests,
harness/podman_discovery.py, docs/design/BACKENDS.md; additionally the two small
source-freshness edits in completion.py/test_completion.py. Production still
selects Docker only. This is not native, VM, online or full-product certification.

## Findings and verified fixes

**C7 — Low: compilation could outlast the dedicated service idle deadline.**
Initial live wiring ran go test after creating tracked containers/volume, while
the service used a15-second idle deadline. A cold/slow compile could consume the
window without another Podman RPC; the service could exit before cleanup, leaving
the discovery fixture unresolved. This was a code/scheduling observation; no
daemon timeout was induced by this review. Fix336ce59 compiles the test binary
before service startup and later invokes that binary with an anchored test name.
Verified source/AST ordering, compiled the test binary in isolation, and exercised
the later direct-binary invocation with stored captures. Status: fixed; actual
final-source native discovery/cleanup remains separately required.

**C8 — Low: live-designated acceptance could fall back to response-derived identity.**
The initial shared capture helper allowed profile_expectations to be missing for
both historical regression and live acceptance. With ANV_PODMAN_DISCOVERY_CAPTURE
pointing to the archived031 body without that field, TestPodmanDiscoveryProfile
passed: expected IDs/path were derived from the response being checked. The
Python driver did supply independent expectations, so this was a fail-open live
test-input gap, not an observed false pass of the current driver.

Fix885ac4b requires independent expectations for the live entry point and retains
the fallback only for explicitly historical regression tests. Its new persistent
regression invokes the actual live test in a child compiled-test process and
requires the specific missing-expectations failure. Independently confirmed the
same stored missing-expectations input passed before and fails after. A stored
control with expectations passes; changing a recorded create ID, returned inspect
ID, or expected configured-volume-root path fails. Status: verified fixed.

No additional concrete parser correctness issue was found within this scope.

## Parser and integrity observations

The parser preserves exact key spelling, rejects duplicate/escaped-equivalent
keys, bounds input/depth, and rejects tested malformed/trailing JSON. Required
fields distinguish missing keys from required JSON null, and use exact types and
values rather than coercion. Container/image IDs, transaction label/token and
runtime path are checked against the supplied profile. Named volume checks bind
name/token/mountpoint/driver/UID/GID/labels and the complete tmpfs-options map;
container mounts must agree with that independently expected volume, path and
read-only/read-write access. Unknown unrelated metadata remains allowed.

Live expectations originate from recorded create IDs, selected image/runtime,
transaction and configured service storage root. Historical capture expectations
remain response-derived regression fixtures and are correctly documented as such.
Metadata does not attest effective kernel/service behavior or authenticate a
host/service independently of its trusted owner setup.

The completion change adds backendprobe and podman_discovery.py without removing
prior source paths or changing gates. The historical regression revisions differ
only in podman_discovery.py. Independently verified their digests differ with the
new coverage and become equal if those two added paths are removed. This is an
actual Git-tree freshness check; it grants no platform/completion evidence.

## Actual commands and results

Linux x86_64, UID1000, Go1.27.4 linux/amd64. Isolated336ce59 checkout overlaid with
the final six files, then verified byte-for-byte against committed885ac4b.
GOPROXY=off/GOSUMDB=off/GOTOOLCHAIN=local prevented network dependency retrieval;
GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off GOWORK=off.
Actual Go binary: /workspace/scratch/toolchain/go/bin/go.

```sh
go test -race -count=1 -v ./internal/guard -run '^(TestPodman|TestReviewPodmanMetadata)'
go test -c -o SCRATCH/podman-profile.test ./internal/guard
python3 -m unittest discover -s harness -p test_completion.py -v
```

All exited0; all seven completion integrity tests passed. The live runtime test
explicitly skipped in the ordinary test run when its capture env was unset.
The compiled binary was then run against stored synthetic inputs, with
-test.run=^TestPodmanDiscoveryProfile$ -test.count=1: valid stored control exit0;
missing expectations, mismatched create/returned IDs and root-path mismatch each
exit1 as required. These are capture-wrapper tests, not new live discovery.

Independent additional cases reject foreign volume name/driver/scope/path/UID/
GID/label, malformed/duplicate/truncated/trailing JSON and oversized input. The
production tests cover missing/null/wrong-type required container fields, unsafe
policy values, identity mismatches and host/foreign volume options. Python AST
parsing and precompile-before-service ordering checks passed without executing
the discovery driver.

Evidence: /workspace/scratch/anv-podman-metadata-review-qq9wddw9/:
final-unit.log, compile-test.log, completion-tests.log,
live-without-expectations-before.log, final-live-wrapper-simulations.json,
independent-metadata.log, independent-source-freshness.log, driver-static.log,
final-source-sha256.json. The isolated reviewer regression is
repo/internal/guard/review_podman_metadata_test.go.

Final SHA-256 (matched committed885ac4b and the main working tree):

```text
0f57e698a369fe977a7b481f2a1f97e5fe790d7e5c0fe1fa17bbaa8771cb7391  internal/guard/podman_profile.go
bd9a0a369076906e1bf2215b42a03d00e34bd4512377a48254fac3038cd771cb  internal/guard/podman_profile_test.go
dfd2b4cf9640426276d606787fdecf5f45a2bdaa566095537bab95f1f492764b  harness/podman_discovery.py
36a06532be15f443ca9916690682dc7bf517c37554def8809758757d9c4d102f  docs/design/BACKENDS.md
2b124d297ffd3d8d7d1cf87def6e4848e567adecef82af962f4d7d1b3e74f1cc  harness/completion.py
121c4c6509dace1cc36c212149a4e6e121d4861b582ae0451e6cb3811ee160a5  harness/test_completion.py
```

Actual final-source native discovery reruns, effective isolation/freezing/resources,
rootless operation, desktop VMs, WSL2, online profiles and full80-gate completion
remain outside this review. No new runtime or release claim follows from these
passing parser/capture/integrity tests.
