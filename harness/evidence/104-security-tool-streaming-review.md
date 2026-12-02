# Security implementation review: fresh streamed tool hashes

Uncommitted implementation over `da935b563933bd0bf6ff4c3704500cb35054893f`. Copied before controls to `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge`. Scope: podman_service.go shared open/full-byte/streamed helpers and validation call change, podman_tool_stream_test.go and three native-core marker additions. Existing securefs/API/platform code is copied/hashed as trust/call context. New actual fingerprint acceptance fixture and discovery-harness integration are excluded and reviewed separately by the backend reviewer. No shared edits, delegation, daemon, network, privilege, commit or push.

**No confirmed defect was found in this bounded static/isolated-test scope.** Actual trusted native tool parity, service/runtime results and performance remain unverified by this reviewer. Early design is separately preserved in `/workspace/scratch/anv-security-tool-streaming-design-review-da935b5.md`.

## Trust, bounds, freshness and ownership

The shared openServiceTool retains the original predicate order: serviceTrustedParents, securefs.OpenFile, f.Stat, TrustedExecutable, optional executable bits, initial size<=128MiB, then native Identity from the same descriptor. Setup errors close the opened descriptor; successful callers own and defer its closure. securefs's existing regular/single-link/no-follow/native identity behavior is unchanged. Full-byte provisioning still reads through LimitReader(max+1), checks read error/actual length, returns the same Path/SHA/Identity plus exact bytes. Existing deferred Close error behavior is unchanged.

The companion streamed path obtains a new held file on every call and captures the same pre-read Identity. streamServiceToolDigest constructs a fresh standard SHA256 and a64KiB private buffer, wraps the source in LimitReader(128MiB+1), uses CopyBuffer, rejects any read error or actual count>128MiB, and returns lowercase hex only on success. Limiting hides an underlying WriterTo fast path; the standard hash has no ReaderFrom shortcut. The supplied buffer controls read chunk size. It does not hash only stat size, stop at an accepted prefix, cache identity/digest/time, use concurrent checks or change any deadline/sampling.

Empty input and successful short/final-EOF reads remain valid byte streams. Nonempty final bytes plus non-EOF error yield no usable digest, including exactly at the cap. Growth beyond initial stat size is handled by the actual byte limit, not metadata. Same-size/same-inode changes are freshly read; test handles are explicitly rewound when directly invoking the pure stream helper. The production companion always starts with a fresh open at offset0. No snapshot-atomicity or trusted-root mutation immunity is added; normal sequential-read limits remain.

Only podmanServiceRoot.validate changes its discarded-byte call to currentServiceToolFingerprint. The loop still processes all four fixed allowed tool paths, compares the entire fingerprint and retains private seccomp/configuration/role checks. Independent source comparison confirms validate is identical after normalizing that one call/arity change. Seven provisioning/config/digest/load/readiness/service function bodies are byte-identical to the exact baseline, including InitPodmanService and createPodmanProvision. Original seccomp bytes/<=2MiB/JSON checks and private-copy equality remain. API/current/native caller code and platform refusal predicates are unchanged in this scope.

Three actual native-core unit markers are added; they require the portable stream tests to execute in uncached native output. Those tests are byte-stream/current-handle controls. Their success does not attest TrustedExecutable acceptance or enable Podman service support on another OS; Linux-only native tool tests remain separate.

## Test semantics and independent controls

Product tests exercise deterministic binary lengths around64KiB, empty/small/multibuffer data, short reads and final(n>0,EOF), exact128MiB-1/128MiB zero goldens, max+1/larger input refusal, partial non-EOF failures, bounded read count/buffer and underlying WriterTo refusal. The same-handle test writes equal-size before/after content and confirms unchanged native file identity but a new correct digest. These do not execute the trusted-path wrapper or a real concurrent fstat/growth race; source inspection establishes that the wrapper does not use stat size as its read bound.

Independent Python hashlib recomputation, using1MiB chunks, confirms both supplied large goldens. A reviewer-only Go control additionally exercises(n>0,EOF) exactly at128MiB, non-EOF errors exactly at128MiB with no partial digest, and finite zero-progress reads compared directly with the old ReadAll(LimitReader) behavior. Its real cap controls confirm total bytes and64KiB maximum reader request and reject underlying WriterTo use.

## Commands and outcomes

Isolated Go1.27.4 linux/amd64. Inherited ANV_* removed; GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1:

```
go test -race -count=1 -v ./internal/guard -run '^Test(ServiceToolStreaming|SecurityStreamingReaderParityEdges)'
```

PASS, exit0,2.052s; all three product groups plus the independent edge group execute. No actual trusted tool, provision/service acceptance or daemon test selector executes.

`python3 /workspace/scratch/anv-security-tool-stream-review-r4_bfpge/independent-security-source-and-golden-controls.py` — exit0; seven unchanged function comparisons, normalized validate equality and independent hashlib goldens pass. Source/control/log bytes are preserved below.

No implementation defect or accidental provisioning byte change was identified. Required actual native amd64/arm64 complete fingerprint parity/refusal and baseline lifecycle/local-publication fault checks are separate. Exact source-matched durations/profiles must establish improvement under unchanged180/210 budgets; unit timing is not a service speed measurement. No deadline-fix, full fault/barrier/recovery, desktop VM/WSL2, online-agent or full-product readiness claim is made.

## Exact reviewed hashes

Shared scoped hashes were rechecked unchanged after controls. Concurrent new actual fixture/harness edits are not covered.

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_service.go` | `b10b168c4d6a148f6f05e8c5a220597ffebfabb441a54da82077d8da1876e82a` |
| `internal/guard/podman_tool_stream_test.go` | `0ada5fb93679629d2c5132e7514bee5845d6454f637eeaa751dc7133e5e76783` |
| `harness/native_core.py` | `c0cfde394b4bdec09fe4ebdd1b8b22817323029b6beed604fb72d72df6d758be` |
| `internal/guard/podman_service_linux.go` | `839f8edfd211f4ade0c016331fbe9253dc6db7792b34589a6ba21168e7faa023` |
| `internal/guard/podman_service_other.go` | `724849b99af7754b4f2909d580e5cb22144308bd752d54960ca955fa1a9cf80b` |
| `internal/guard/podman_api.go` | `acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b` |
| `internal/securefs/fs.go` | `bfd3985c0e337e430d10b9e70de5409a60b10b7c2825853028078141e445dac3` |
| `internal/securefs/fs_unix.go` | `d9a6f3db12b6502136a90571d7f3dbb3223a20bdf46ee1fac3ed5e2a703841f3` |
| `internal/securefs/identity_unix.go` | `0f6f0af74781c79d2f18e64aadc19f0ee014ecd14f535b2f9f7ade540a29fdef` |

## Preserved controls and logs

- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/review-manifest.json`: `67deff1188b79ef31da47e99461b26e3bc7b53deb8914ee8ea16d81b238f7f30`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/baseline-service-da935b5.go.txt`: `25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/independent-source-comparison.json`: `1c99b883f1f321bf7bb52cc6a58c33830e7cba88a6b69acbff5a6ed44760faaa`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/independent-hashlib-goldens.json`: `aac12f19fd30761bff310de1018a91da8f96eb8603e0f3b6dcb23685c9bcf633`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/independent-security-source-and-golden-controls.py`: `deda7cc269440f091b0a4fa3f403dab2d8a3a55b860c27335611df2f2a234e97`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/independent-security-source-and-golden-controls.log`: `e061a6709198ef922f3e5ccc9d014e0ab7fb456e2728f0f1273160a5fed9c5a8`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/internal/guard/reviewer_security_stream_edges_test.go`: `efa26c2b6678ba1a9f1d5e3ccdcb107e3abd5fe46a5fd4dbd6b582a84e8d5fd1`
- `/workspace/scratch/anv-security-tool-stream-review-r4_bfpge/review-isolated-stream-tests.log`: `dd3d96806e2ff8095ecd55160ba81787dfdc2752914c2b2e62c3671e5423ad6b`
