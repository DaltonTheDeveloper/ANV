# Read-only Windows closure-test follow-up

No defect found in the reviewed test-only correction. The prior cross-platform `Stat`/`os.ErrClosed` expectation is inappropriate on Go 1.27.4 Windows. The replacement retains a strict closure assertion and strengthens its positive control; production implementation is unchanged.

Base: `19da819401b5a1e9ea0ead627e9fdcbdd716b2fd`. Isolated copy: `/workspace/scratch/anv-backend-live-windows-test-7bcek_a6`, generated from the pinned Git archive and refreshed with only `podman_live_publication_test.go`. No shared edits, provider/daemon resources, network, privileges, commits, pushes or delegation were used. The earlier backend report and original failed/native evidence remain unchanged.

Go 1.27.4 source confirms Windows `File.Stat` calls `statHandle` directly, without the poll FD closed-state lock or error normalization. In contrast, `File.Read` delegates through `pfd.Read`, whose Windows regular-file path uses `readWriteLock`; closed FD state produces `poll.ErrFileClosing`, normalized by `os.File.wrapErr` to `os.ErrClosed`. This supports the test correction independently of any assertion about a new native run. The owner's reported four native Windows failures are consistent with the old assertion; this review did not independently parse or reclassify those run logs.

The revised test first requires a nonempty one-byte read buffer on the real open empty file to return exactly zero bytes and `io.EOF`. After refusal/cleanup, it requires exactly zero bytes and `os.ErrClosed`, so an unchanged open empty file cannot pass by returning EOF. `Stat` is diagnostic only and logs its actual error. All six data/lifetime/Parent/session/journal/seal substitution cases, original-capability closure checks, and foreign-capability/repeated cleanup checks remain in place. No production guard, timeout, cleanup behavior or native custody condition was weakened.

Local command, with Go 1.27.4, inherited `ANV_*` variables removed and `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1`:

`go test -race -count=1 -v ./internal/guard -run '^Test(PodmanLivePublication|JournaledPodman)'`

Result: PASS, 4.952s. This is Linux execution only. The prior reviewer temporary-file controls were also Linux-scoped and are not Windows runtime evidence. Native Windows rerun, ongoing backend qualification and full-product gates remain separate/pending.

Exact reviewed source SHA-256:

- Previous test at base: `f14e988a7a2e37ec2a5bbe4d96bf75e1da7d5da6e7acbf20c74855a216d581ca`
- Revised test: `f6cddc9deb1392d7d141446956f93a27021bdca625bfb81ae505190d257b6cf6`
- Unchanged `podman_live_publication.go`: `a759ef8a3157e1e67eac73b3b158f61595896eb0a90e1667796d183701598dec`
- Unchanged `podman_provider.go`: `febc7254b0a8c96e21aa7ae95ede8433edc522b76af87c39d177c8929606ed6b`

The revised source is preserved as `anv-backend-live-windows-test-source-19da819.go.txt`; log: `anv-backend-live-windows-test-local-19da819.log`. The companion manifest records all artifact and inspected Go standard-library source hashes. Native Windows success is not claimed.
