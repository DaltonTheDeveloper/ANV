# Native-start locator metadata: artifact verification

Application/harness source: `35e5c90ac0c47781b63686ce2f0dd91a8147b11a`.
The independent PR checkout reports `6644c346899b79cc44ee064b39bd1ff40fca6f20`.
Both have full Git tree `679e3d98808df574d3fca6f31deeb89361859b04`.
Source-critical digest: `2ba08874571c5c23b5dd882c8a2e09c91837b46e13dda3ad3b0857b837b39894`.
Later documentation/evidence checkpoints must preserve that source-critical tree;
their full Git source archives differ. These are development candidates.

[Proof088](088-native-start-artifacts.json) records 12 artifact IDs and their full
GitHub ZIP SHA-256 digests: four native Linux backend bundles, six push native-core
reports/build pairs and two independently assembled candidates. The ZIP bytes,
internal manifests and exact Git source archives verify. Both empty-cache native
builds per target match the candidate bytes; all six binaries match across the two
assemblies. Two local Linux empty-cache builds also match. Downloaded binaries
were not executed for artifact verification.

[Results087](087-native-start-hosted.json) preserve completed job metadata and
normalized native-backend/Docker logs. Actual backend reports are preserved in
`087-native-start-service-{amd64,arm64}-{push,pr}-actual.json`. Each passes all
15 aggregate checks, six native-locator storage facts, prior 14 terminal commands
and retirement/custody/kernel/archive/cleanup controls. The original strict live
locator and Parent are stored unchanged, then reloaded after writer closure; the
loaded locator supplies later read-only running/ordinary-delete retirement checks.
The earlier model prefix is expressly retrospective/synthetic and
`provider_order_qualified=false`. This does not qualify started-before-request
ordering, a no-further-action barrier, provider crash recovery or Work admission.

All six native core suites pass twice. Artifact verification additionally checks
every one of the eight native-start process-death subcase PASS markers on each
native target, independently of the group PASS marker. Golden old-byte/old-reader
compatibility, copy/state/size/fault/identity and reserved-budget controls remain
separate from actual capture provenance. Both assemblies, Docker regressions and
Linux/macOS race/vet/build/pinned source scans pass. The two full-product jobs fail
for the separately required 80 incomplete gates; their actual reason was checked.

| Workflow | Push | Independent PR |
| --- | --- | --- |
| Actual native backend | [46838450350](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838450350) | [46838459043](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838459043) |
| Six native core/build/assembly | [46838450353](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838450353) | [46838459060](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838459060) |
| Docker/source regressions | [46838450390](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838450390) | [46838459026](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46838459026) |

To replay without network access:

1. Obtain the 12 ZIPs listed in Proof088 from GitHub Actions with authorized
   repository access. Keep the original bytes, named
   `github-actions-artifact-ID.zip`, in one directory. Do not extract/execute them.
2. Run in this checkout:

   ```sh
   python3 harness/evidence/088-verify-artifacts.py /path/to/zips
   ```

The verifier pins a private local Git view to the recorded source, checks safe ZIP
paths/digests/manifests/archives, required native groups and eight death subcases,
native byte equality and preserved report equality. It independently requires the
captured-locator fact set, synthetic-prefix qualification flag and absence of
barrier/cleanup authority, plus the existing finite-command and retirement facts.
Actual replay output is in [088-artifact-replay.log](088-artifact-replay.log).

[Early review085](085-early-native-start-locator-review.md) and
[implementation review086](086-independent-native-start-review.md) preserve exact
scope/hashes and the corrected getter-poisoning gap. Complete bytes surviving a
failed return cannot prove successful original publication or resume Work. Legacy
parent-only histories remain permanently ineligible for native proof. Full
VM/WSL2/portable trusted-app/PTY/text/dependency/network/real online-agent/package
gates remain mandatory; the full release is BLOCKED and goal ACTIVE.
