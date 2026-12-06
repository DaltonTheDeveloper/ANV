# Reproduce the retained-custody checkpoint

Application/harness source:221bcdeb2d3f4a7a22eab69a878cc09eb1a974c7.
PR merge source:5889023b85a5cca0841cf7df1d917f823c74d9bf. Both complete Git
trees are b4c0801da47f304d3db69779b02aee7fd257f2ed. This is bounded component
evidence and development candidates; all80 full-product gates remain pending.

Download the12 artifacts identified in073-retained-custody-artifacts.json through
the authenticated GitHub API/tool. Name each ZIP github-actions-artifact-ID.zip.
The offline replay executes no downloaded binary and uses no network:

```sh
python3 harness/evidence/073-verify-artifacts.py /path/to/zips
python3 harness/completion.py
python3 harness/completion.py --require-complete # expected refusal:80pending
```

Replay verifies ZIP digests/paths/bounds, internal checksums, exact Git blobs/modes
and source markers, six uncached native reports/required PASS markers, two clean
builds per target, cross-run binaries and four actual Linux backend bundles.
Saved native reports are compared byte-for-byte; saved backend observations are
compared structurally to the ZIPs. Require11fixture checks,14terminal command
outcomes and protocol facts, five same-process kernel snapshots, original kernel
negative controls, unchanged parent custody across unmount, live identity retirement,
permanent failed-session refusal, exact cleanup and service lifecycle. Local source
verification uses a temporary local clone pinned to the historical commit.

Additional local Linux amd64 native-core/two-empty-cache builds passed and their
bytes match CI; this does not attest another platform. Six imported native report
bytes retain their exact downloaded hashes, including Windows line endings.

Fresh privileged synthetic acceptance uses the existing managed fixture on an
actual native Ubuntu24.04 amd64/arm64 host with Podman4.9.3, crun, cgroup-v2/freezer,
Go1.27.4, Python3 and explicit test-administrator sudo. Exact prerequisites and
CI-only preparation are in docs/design/PODMAN_SERVICE.md. Use a new output path:

```sh
python3 harness/podman_discovery.py amd64 /tmp/anv-custody-report --managed-service
```

Run outside agents with synthetic data only; match the architecture argument to
the host. Unknown outcomes retain the fixture. Never delete markers/sockets,
force restart or blindly retry a mutation. Review070 is separate isolated/static
proof at recorded hashes;072 records actual later native/Docker/six-target results.
Its scratch-only test is preserved as070-reviewer_custody_test.go.txt for replay
in an isolated exact-source package using the command in the review.

Production retention is per operation; no public common Work/Trusted/recovery,
prestart/first-mount custody, V2 journal, native VM/WSL2, PTY or online auth admission
is added. The full cross-platform contract remains mandatory and release BLOCKED.
