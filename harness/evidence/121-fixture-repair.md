# Hosted CLI fixture failure and repair

2026-12-02. Failed source: `7deb5f0e135e0a8f475d786d3e34414362ed7c02`.
This checkpoint preserves the failure; it does not qualify the corrected source.

## Observed CI

- [Six-native run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46947032743):
  all six actual OS/architecture jobs fail only the new
  `TestReviewedChangesCLIManualAndProjection` legacy/signed key fixture at
  `changes_test.go:149`; candidate builds/CLI fixtures are not reached and assembly
  is skipped. The individual decoded logs are retained in the controls bundle.
- [Verify run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46947042280):
  macOS unit fails the same setup; Ubuntu unit is cancelled and artifacts skipped.
  Docker isolation and contract validation pass. Full-product completion fails
  for all 80 pending mandatory cells, as required by the BLOCKED gate.
- [PTY](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46947070195) and
  [normal backend](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46947051040):
  both actual Linux architectures pass each workflow.
- [Publication](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46947061092):
  all four scoped shards pass. Green component jobs do not replace native,
  packaged-byte or complete-product acceptance.

## Cause and correction

The test created its synthetic key directly in `t.TempDir()`. Go1.27.4 creates
the numbered temporary child with0777 subject to umask. Under022 this is0755,
which correctly fails the existing owner-private key-parent requirement. The
same fixture also failed on Windows; its generic temporary directory did not
use ANV's protected native private-directory initialization. No exact Windows
ACL cause is inferred from this Linux reproduction.

The repair changes only the test: create a new `keys` directory with the public
`vault-init` command, then call public `keygen`. Both must succeed before the
existing `--key-file` rejection and no-patch assertions. Errors are reported
explicitly. No application source, private ownership/permissions/ACL predicate,
key whitelist or sandbox policy is changed. Local verification previously ran
under a restrictive default umask, masking this fixture mistake.

Observed locally with Go1.27.4 linux/amd64:

```sh
# Baseline 7deb5f0, before the test repair: exits1 in both subtests.
(umask 022; go test -count=1 -v -run '^TestReviewedChangesCLIManualAndProjection$' ./cmd/anv)
# Corrected fixture: both subtests pass under each umask.
(umask 022; go test -count=1 -race -v -run '^TestReviewedChangesCLIManualAndProjection$' ./cmd/anv)
(umask 077; go test -count=1 -race -v -run '^TestReviewedChangesCLIManualAndProjection$' ./cmd/anv)
(umask 022; make verify)
```

The final command passes contract validation, Go race tests, vet and build;
contract validation still reports80/80 incomplete. Independent read-only review
copies baseline/revised source and independently reproduces the022 failure/pass.
See [review](121-security-fixture-review.md) and
[compressed controls manifest](121-fixture-controls.json). The archive retains
seven failed decoded job logs, five final job snapshots, local before/after/full
logs and independent before/after controls. It can be read with
`tar -xOzf harness/evidence/121-fixture-controls.tar.gz MANIFEST.json` without
extracting or executing any artifact. The manifest pins each member's hash.

## What remains

Push the corrected fixture on the same branch/PR and rerun actual native
Windows/macOS/Linux AMD64+ARM64, compiled signed CLI workflow and assembly.
Compare canonical packaged and PTY bytes using their real artifacts. Preserve
this failed run separately. Runtime changes are not necessary for this repair.

Then finish the sandbox full-change workflow only after separately reviewing and
qualifying exact-container path-status/ancestor/error observations: successful
TAR omission is never absence authority. Network/dependencies/limited real agents,
public Podman Work/recovery/barriers, native/VM/WSL2 backends, portable trusted
injection, packages and final attack/review gates remain mandatory. No narrowed
Linux completion claim, release, merge or publication is authorized.
