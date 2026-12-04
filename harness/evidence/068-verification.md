# Reproduce the finite exec/archive component checkpoint

Application and harness source: `ce230b8388d3cf8f907b2bc2bbce50981cbb2a0c`.
PR merge source: `b0ccaf1a91ade5cda1d8783dff93819ade80b9bd`. Both have the
same complete Git tree `40aa8a23bf4ab23e5e3265059cb73a641422f372`.
This verifies development candidates and bounded components. All80 complete
product gates remain pending; release BLOCKED, goal ACTIVE. No publication.

The IDs, service-provided ZIP digests, native report hashes and binary checksums
are in `068-finite-exec-artifacts.json`. Obtain its12 GitHub Actions artifacts
through the authenticated GitHub download tool/API. Name each downloaded ZIP
`github-actions-artifact-ID.zip` in one directory. Run from this checkout:

```sh
python3 harness/evidence/068-verify-artifacts.py /path/to/zips
python3 harness/completion.py
python3 harness/completion.py --require-complete # expected refusal:80 pending
```

The replay uses no network and executes no downloaded binaries. It checks ZIP
digests/paths/bounds, internal checksums, exact committed source blobs and modes,
two candidate source archives, six uncached native reports and required executed
test markers, two clean build pairs per target, cross-run six-binary equality,
and four actual native Linux backend observation bundles. It compares preserved
reports to the downloaded bytes, requires all14 terminal command outcomes and
the observed101 protocol, nine fixture checks, five same-process kernel snapshots,
the original host-kernel negative controls, exact cleanup and service lifecycle.
It clones only this local repository into a temporary source view pinned to the
historical application commit, so later documentation commits do not break proof.

The root also ran the actual local Linux amd64 native-core driver, including two
additional empty-cache builds. Its binary equals the downloaded native candidate;
this local comparison is recorded separately and cannot attest another platform.

Fresh actual backend execution requires a disposable native Ubuntu24.04 host
of the selected architecture, Podman4.9.3, crun, cgroup-v2/freezer, Go1.27.4,
Python3, trusted fixed system prerequisites and explicit test-administrator sudo.
See `docs/design/PODMAN_SERVICE.md` for the exact CI-only preparation and commands,
then run `harness/podman_discovery.py ARCH NEW_OUTPUT --managed-service` outside
agents with synthetic data only. Unknown completion retains the private fixture;
never remove its marker/socket or blindly retry a mutation.

Independent archive-framing review064 and finite-exec/archive review065 have
different scopes and exact hashes. The former's three findings were fixed and
independently retested. The latter found no confirmed defect in its bounded
implementation scope; its isolated controls are separate from actual CI evidence067.
The report's ARM-only runtime status reflects its report time;067 records the
later completed amd64/Docker/native regressions. Neither review certifies the full
product. To replay065 independent cases, copy the two065 reviewer .go.txt files
to their matching names in an isolated exact-source guard package and use the
focused command/environment recorded in that report. Never modify production
files or run the privileged acceptance fixtures with real credentials.

Public Podman Work/Trusted/recovery, V2 durable recovery and project/auth intake
remain disabled. Interactive PTY, arbitrary borrowed input, VM/WSL2, explicit
network/separate limited real agents, portable trusted-app injection, full text
changes/dependencies, complete migration faults and final packages/review remain
required. Exact prerequisites for unresolved full-product cells stay in the
mandatory completion contract; runner/account choices are owner-deferred.
