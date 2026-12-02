# Bounded tool-fingerprint fixture/harness review

Final result: the native parity fixture and managed driver checks are consistent with their bounded claim. The minor exact-integer schema finding was corrected and independently retested; no additional confirmed fixture/harness defect remains in the reviewed final source. No actual new native qualification is claimed.

Base: `da935b563933bd0bf6ff4c3704500cb35054893f`. Initial isolated source snapshot: `/workspace/scratch/anv-backend-tool-parity-5dz1w0zl`; final harness copy: `anv-backend-tool-parity-final-harness-da935b5.py.txt`. Reviewed `podman_tool_fingerprint_acceptance_test.go` and its managed-service driver block; the streaming implementation has a separate security review. Dependency sources and native-core marker additions were read for context/build. No shared edits, installed-tool modifications, provider resources, privilege/daemon/network execution, credentials, project inputs or delegation were used.

The fixture selects the existing authenticated service, checks all four fixed tool roles against the selected provision, compares the full-byte hash/path/native identity with two calls to the fresh streaming helper, and requires valid original seccomp JSON equal to the private copied bytes. It changes only each local expected digest, restores it before further checks, requires validation refusal and a successful restored `a.current`. It exports fingerprints/lengths/booleans rather than original bytes. Source inspection shows no provider resource method is called; the zero-resource field is a scoped fixture assertion, not an instrumented wire-count proof. The 45-second context is checked before success; the driver's checked subprocess uses the existing 60-second default. The native fixture alone does not modify installed tools to challenge same-inode changes; separate portable stream controls and implementation review cover that mechanism.

Initial harness `f79f8e0b35143435bfc850fd123f91fa6d6ed3a5cfbd8630f886ff42da182bb6` correctly rejects 23 malformed/negative cases beside its valid control, but accepts `resource_requests_submitted=False` and `0.0` via Python `== 0`. This is a narrow evidence-schema issue, not provider authority. Final source requires exact `int` zero. It also requires exactly one anchored `--- PASS: TestPodmanToolFingerprintParity (duration)` marker, retaining the duration separately; the exact single JSON marker, four roles, row/top-level schema, selected service identity, provision fingerprint equality, per-role byte bounds, true comparison/refusal flags and false scope claims remain mandatory.

Final extracted driver controls: 32 cases, one valid accepted and all 31 negatives rejected. They cover sparse/missing/wrong roles, hash/file/service mismatches, extra/missing schema, classification, raw-byte Boolean/zero/limit, comparison/refusal/copy flags, positive/Boolean/float resource counts, unsupported scope, skipped/missing/duplicate/malformed JSON output, checked nonzero result, timeout, missing/duplicate/wrong/unanchored PASS, marker-with-SKIP and malformed duration. Checked call failure/timeout cannot reach the capability assignment. The skip control without a fixture marker is not native execution evidence.

Commands/results:

- `python3 /workspace/scratch/anv-backend-tool-parity-controls-da935b5.py`: initial 24 ordinary cases plus two accepted numeric-type counterexamples, preserved in the initial log.
- `python3 /workspace/scratch/anv-backend-tool-parity-final-controls-da935b5.py`: all 32 final expectations pass.
- Isolated Go 1.27.4 with inherited `ANV_*` variables removed, `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1`: `go test -race -count=1 -v ./internal/guard -run '^Test(PodmanToolFingerprintParity|ServiceToolStreaming)'` passes in 1.646s. All three portable stream tests execute; the actual service parity fixture explicitly SKIPs because no actual service is provided. This is compile/portable-control evidence only.
- Python compilation passes. Removing only the new parity driver block yields a whole-program AST identical to the pinned base, SHA-256 `e859888c87799c989ffc20b2867bbe8d61b4e7e29aa5431e1b9db53d49b2c978`. Existing basic/fault/profile budgets, validators, retention and cleanup logic are unchanged.

Final operative source SHA-256:

- `internal/guard/podman_tool_fingerprint_acceptance_test.go`: `ef0d930fac3ab37e1367e73f0a7bac99919cf9e41d77948ca8266351aa111328`
- `harness/podman_discovery.py`: `cbd795c53e8776feeea6af55ce6f460be85dec2bbd65551e0ea83a42b2ad9137`

The companion `anv-backend-tool-parity-review-manifest-da935b5.json` preserves exact initial/final/dependency hashes, control sources and logs, including the original schema counterexamples. Actual source-matched native tool parity, CPU attribution/timing, wider provider fault/order/barrier/recovery/public Work and full-product completion remain outside this review.
