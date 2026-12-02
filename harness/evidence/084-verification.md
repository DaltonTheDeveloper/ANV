# Native retirement component: artifact verification

Application/harness source: `153258cc4b9e4dd8d4cd156589aadfcf32e2675c`.
The independent PR checkout reports `0ade657c397eae2ef1fec3acd7fe8fb151854a17`.
Both have full Git tree `377702890c6722146096f506de45181ff787f38f`.
Source-critical digest: `b3838c9ac691c9bdfa2022adc3194317d17ba891926bd3a948368fe418d9f396`.
Later documentation/evidence checkpoints must match that source-critical digest;
their full Git source archives differ. These are development candidates.

[Proof084](084-native-retirement-artifacts.json) records 12 artifact IDs and full
GitHub ZIP SHA-256 digests: four native Linux backend bundles, six native core
reports/build pairs from the push run and two independently assembled candidates.
The ZIP bytes match those digests. All internal manifests and exact Git source
archives verify. Both empty-cache builds per target match candidate bytes; all
six binaries match across push/PR assemblies. Two local Linux empty-cache builds
also match. Downloaded binaries were not executed for this verification.

[Results083](083-native-retirement-hosted.json) preserve completed job metadata.
Both actual native backend runs pass 14 aggregate checks, 14 terminal commands,
the captured live negative and normal acknowledged-delete retirement positive,
seven structurally valid changed binding/native expectations, and eight explicitly
separate synthetic subtree/absence/replacement/cleanup controls. Actual reports
are in `083-retirement-service-{amd64,arm64}-{push,pr}-actual.json`.
All six native core suites and both assemblies pass. Both Docker regressions and
Linux/macOS race/vet/build/pinned source scans pass. The two full-product jobs fail
for the separately required 80 incomplete gates; their reason was checked.

| Workflow | Push | Independent PR |
| --- | --- | --- |
| Actual native backend | [46833162094](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833162094) | [46833172429](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833172429) |
| Six native core/build/assembly | [46833162350](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833162350) | [46833172430](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833172430) |
| Docker/source regressions | [46833162093](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833162093) | [46833172486](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46833172486) |

Replay without network access:

1. Obtain the 12 ZIPs listed in Proof084 from GitHub Actions (authorized repository
   access is required). Keep their original bytes and name them
   `github-actions-artifact-ID.zip` in one directory. Do not extract or execute them.
2. In this checkout, run:

   ```sh
   python3 harness/evidence/084-verify-artifacts.py /path/to/zips
   ```

The verifier uses a private local Git view pinned to the recorded source, so later
documentation commits do not change source comparison. It checks safe ZIP paths,
digests, manifests, archives, native test markers, byte equality and preserved
report equality. It independently checks the finite-command outcomes, locator
CID/init/image/transaction, running/retired observations, refusal/control sets and
explicit lack of barrier/cleanup authority. Actual replay output is preserved in
[084-artifact-replay.log](084-artifact-replay.log).

The first 4d22ca9 trials remain failed in [history082](082-first-retirement-binding-failure.json).
Static core review and isolated fixture/harness review are in081, with exact
hashes, the fixed cleanup-reporting gap, caller image conversion and scope limits.
Passing snapshots do not establish durable locator publication, late-action
exclusion, provider recovery or public Work admission. VM/WSL2/PTY/network/auth/
real online agents, packages and all other full-product gates remain mandatory.
