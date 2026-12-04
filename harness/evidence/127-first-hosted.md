# 127 first actual reviewed-workspace attempt and fixed diagnostics

Source: `55a24c518c6e44ede4e3731984af4e5cae874604`.
[Push run46976714811](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46976714811).
Native Ubuntu24.04 AMD64 and ARM64, Linux7.0.0-1020-azure, Docker28.0.4,
Go1.27.4, actual synthetic root-run fixtures. Both jobs fail, and both failed
producer reports correctly retain qualification=false and cases=[].

Both root prelude suites execute/pass present, empty and raw-absence UID65534
controls, nine unsafe-type/error children, owned-FD noninheritance and intentional
inheritance positives, typed pidfd/close and closed-standard-input refusal.
These tests run against their separate synthetic filesystem fixtures; they do
not prove real Docker tmpfs/process/cgroup custody or complete agent confinement.

The following `backend-check-changes` fails with bare `ANV: guard refused` on
both architectures. No21-case project workload executes. Precise refused branch
is unknown, and post-failure resource cleanup was not separately recorded by
this driver. No allocation retry, adoption, permission repair or guard bypass is
performed. Failure is not reclassified as a passing negative-control test.

Original service ZIP SHA256s, exact driver/source and primitive-log links pass
local verification without executing downloaded binaries:

| Architecture | Artifact | ZIP SHA256 |
| --- | --- | --- |
| AMD64 |15657373297|`2b65e8b18a3086a3e8b74b0286a07ce7029c0d8204924faa88a7e61481762cf6`|
| ARM64 |15657493187|`a6987a1c8b1bf7b3366ddc8915643cbeb21173a96ffe4ba8f5be17c77c21f651`|

Original3-member ZIPs are127-first-reviewed-{amd64,arm64}.zip; decoded reports,
identities and metadata are127-first-reviewed-results.json. No signed temporary
download URL is published.127-initial-jobs.json records the concurrent job
snapshot: all six native jobs/assembly, both legacy PTY jobs, Docker isolation,
Linux/macOS unit/scan, contract and both backend jobs pass; four publication
shards were running. All four subsequently passed;127-publication-final-jobs.json
preserves that completed result. No jobs were cancelled for the diagnostic push.
These job statuses are not a new downloaded native/package
byte qualification. Full product completion remains red/all80 pending. Prior
Podman failures123 remain preserved; a successful later run does not identify
their earlier causes.

## Diagnostic-only next change

Exactly49 formerly bare errors in native prepare/capture/daemon-current gain
fixed bounded phase descriptions. No dynamic PID/path/daemon output/project or
key material enters diagnostics. Same return arity and wrapped guard sentinel
preserve errors.Is/refusal semantics. All conditions, commands, deadlines,
success paths, policy and cleanup operations are unchanged.

Independent machine-checked line-diff review:127-diagnostic-review.md and
127-diagnostic-proof.json, final native source SHA256
`d5ef453a83cf997d50c9a91bbdd0a94ce7097836d8804d1bffa906de5cc3fd0a`.
Focused Go1.27.4 race guard/CLI tests pass4.161s/1.297s:

```sh
go test -race ./internal/guard ./cmd/anv -run '^TestReviewedWorkspace|^TestRuntimeStateCLI' -count=1
```

Log:127-diagnostic-tests.log. This is not an actual native correction/qualification
yet: the next hosted result must identify the precise failure, then any fix
requires fresh checks. The runnable command remains:

```sh
ANV_REVIEWED_EVIDENCE_DIR=/absolute/new-evidence-directory bash harness/reviewed_workspace.sh
```

No mandatory scope changes. Goal ACTIVE/release BLOCKED; branch/PR unchanged,
no merge or publication authorized.
