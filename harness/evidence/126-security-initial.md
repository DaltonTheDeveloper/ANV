# 126 early native reviewed-workspace implementation review

Read-only initial implementation review over `40c6d3f76ccf859999745ed816602f7bc684c831` plus the copied uncommitted files. Snapshot: `/workspace/scratch/anv-security-126-initial-5jdybymt`. Shared production files were not edited. Only scratch source, tests, logs and this report were written. No external network, Docker/Podman daemon, privilege escalation, real credentials, deployment, commits or delegation were used. Own child-process/AF_UNIX/FIFO fixtures are synthetic and unprivileged.

## Initial result

No critical/high bypass has been confirmed in this bounded review so far. One Low compatibility defect was reproduced. This is not final implementation approval: root native custody, effective-freezer/runtime behavior, source/FD nonexposure and the entire new stream/PTY flow still need fresh actual Linux amd64/arm64 acceptance and a final source-pinned review. Product tests/harness were still being added; other platforms and full-product gates remain pending.

## F1 Low: unrelated valid Unix pathname rejects Docker listener association

`dockerChangesListener` applies strings.Fields and requires every table row to contain exactly7/8 fields. Linux Unix socket pathnames may contain spaces. A valid unrelated `/tmp/ordinary socket` row therefore causes refusal, even with the unique correct `/run/docker.sock` stream listener present. This unnecessarily makes native admission depend on unrelated ordinary host applications. It is a refusal/compatibility defect, not a proved listener-adoption or credential bypass.

Reproducer `TestSecurityDockerListenerValidUnrelatedPath` first accepts a valid fixed-listener row, then adds a valid unrelated pathname containing a space and fails with “valid unrelated pathname prevented fixed-listener association”. Its source and failing log are retained in the snapshot.

Recommended correction: parse the fixed leading7 columns and retain the remaining pathname as one field without normalizing it into the Docker path. Keep exact approved path matching, duplicate/ambiguous selected-listener refusal, protocol/listener/type/state/inode checks, byte bounds and malformed/control-character refusal. Do not infer that a namespace-wide socket table belongs only to dockerd; the existing positive dockerd FD→socket-inode association must remain.

## Source checks completed

The full CLI/guard/metadata/native/read files and work/main/stage hooks were read. New CLI commands bind the existing checked plan/candidate union, preserve independent signed V2 authority and re-read the signer/baseline/plan before exclusive patch creation. The test runner parameter is a closed package-level seam, not a selectable runtime plugin. The key-file allowlist remains closed. Stream status1..124 and PTY nonzero refusal/unverified guest status remain separate. No new project-value, auth, network, host-apply, VM or Podman admission path was found.

The constructor checks standard descriptors before native retention, pins the default protected Docker layout, captures a bounded canonical root PID file and separately binds listener-creator credentials versus dockerd lifetime. The namespace socket row plus a currently held dockerd listener FD matches the limited125 contract, including PID1/systemd creation. It is correctly not described as authenticating the CLI's independent socket connections. Native content reads use O_PATH metadata, reject nonregular/multilink/oversized/wrong-owner leaves before content access, and reopen only the held inode through the verified own proc namespace. Raw ENOENT stays distinct from type/read errors. Whole native checks surround collection. Original data/session handles are closed before background cleanup, and named result/error defers suppress failure maps; no confirmed cleanup/result-order bypass was found.

The trusted-host/same-UID exclusions from124 remain essential and unchanged. This report does not reintroduce hostile-host process enumeration or a general provider barrier as a requirement.

## Narrow isolated checks actually run

Offline Go1.27.4 linux/amd64, ANV_*/GIT_* inherited variables removed, GOPROXY/GOSUMDB off, GOTOOLCHAIN local, GOENV/GOWORK off, CGO_ENABLED1:

`go test -race -count=1 -v ./internal/guard -run '^TestSecurity(Changes|DockerListener)'`

Overall expected FAIL (2.082s) solely at the reproduced F1 control:

- `TestSecurityChangesRawLookupTypes`: PASS. Missing leaf/missing parent/ordinary missing child are absent; symlink/dangling-link/regular-file ancestor/directory/FIFO/socket/invalid-path and cancelled input refuse without usable data. A reviewer-owned regular leaf is rejected rather than presented as sandbox UID65534 data. This is component-level lookup testing, not validated tmpfs custody.
- `TestSecurityChangesHandleCLOEXEC`: PASS. An own child cannot observe the owned directory descriptor or os.Root; an intentionally inherited ExtraFiles descriptor is independently detected as the positive control. Non-CLOEXEC admission refuses/closes, and successful closure is idempotent. This does not replace actual Docker guest/subprocess FD-exposure controls.
- `TestSecurityDockerListenerValidUnrelatedPath`: FAIL as described above, with its fixed-listener positive passing first.

## Remaining review points, not confirmed bypasses

The current source rechecks that six init namespaces differ from the observer at each gate; it does not yet retain/compare their original namespace identifiers. This should either acquire a bounded initial identifier map or be described accurately before claiming namespace-identity continuity; guest escape remains prevented by the existing guard/cgroup/caps/seccomp boundary, and no in-scope namespace-change exploit was established here. The preflight's kernel marker check currently rejects microsoft but lacks the additional wsl marker used by the existing PTY helper; align the known-marker refusal and retain the explicit limitation that release strings do not qualify custom WSL kernels. These observations were sent early for consideration; they are not represented as executed native failures.

Final review should use the completed product/harness snapshot, actual canonical candidate recipe and both architectures, including positive root native custody, original init/cgroup/freezer/mount bindings, special/alias/mount/root/service/PID/namespace changes, no inherited supervisor descriptors, empty/create/edit/delete/all-deleted outputs, plan/signer changes, cancellation/restoration/close/cleanup suppression and preserved legacy regressions. Unknown setup must refuse without fallback; actual failures must remain recorded.

## Exact initial reviewed source hashes

| File | SHA256 |
| --- | --- |
| `cmd/anv/work_changes.go` | `7f458a22e58fc09df39964e6f25c11e9b736c9e8951a5e60ee4cc9ced701c39b` |
| `cmd/anv/main.go` | `dee2fe53db7f1cedb8677b7c152fb1a6fb634a9e3ff4811ab38cc6ec9b063709` |
| `internal/guard/work.go` | `1262200b42be6e12fb49be583cc337c0c8f978d50a7a6bc1566f4bcb024c61e1` |
| `internal/stage/changes.go` | `b10451b61f55bcabb4cda4d9a84f57f41bf2fc290399129944829d840e6c212c` |
| `internal/guard/work_changes_metadata.go` | `7f35c78d6c29433b1e25a782aa87bdfb5f9c7c2cc2ac771e5aed80cc0251331b` |
| `internal/guard/work_changes_other.go` | `6439b293fa52f0c1b951aef924052fd5f290b0c9202183e68aca2bc5e32c1462` |
| `internal/guard/work_changes_read_linux.go` | `78d67f8780ebd2562ea325af4c857291c14e415a602e234f325236f479c04a45` |
| `internal/guard/work_changes.go` | `1c6e878c8c351ee087855b91851e5d2705d5a25701afb56209d0c4c021c3ad97` |
| `internal/guard/work_changes_native_linux.go` | `6497ab2a9972c2e1d97fe6566fcd611db79decc656c263674500cc34db886044` |

Control/source/log hashes: `/workspace/scratch/anv-126-security-initial.hashes.json`.
