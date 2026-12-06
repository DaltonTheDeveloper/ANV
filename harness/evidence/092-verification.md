# Exact API observations: verified component checkpoint

Application/harness source: `5a7e45e346e058dae9cb05c3a270033ffa358941`.
Independent PR checkout: `8d21a28c0b5bd4fbeb89edc547c2174182efc2d3`.
Both have full Git tree `982fc05d068540c851cffe9eb4965b4e02279533`.
The148-file source-critical digest is
`c58e97f8f9e642d14c9ba2b56ecb281d7ea40e7148f4c647ee0bb91ea7c5830c`
(manifest090). Later documentation/evidence checkpoints preserve those bytes;
their full source archives differ. These are development candidates only.

[Proof092](092-api-observation-artifacts.json) records12 artifact IDs and full
GitHub ZIP SHA-256 digests: four actual native Linux backend bundles, six native
core reports/build pairs and two independently assembled candidates. Every ZIP,
internal checksum and exact-Git source archive verifies. Both empty-cache native
builds per target match the candidate bytes; all six binaries match across the
independent assemblies. Both local Linux clean builds also match. Downloaded
binaries were not executed during archive verification.

[Results091](091-api-observation-hosted.json) records completed jobs and normalized
backend/Docker logs. All six native suites pass twice, including the five new API
protocol/state/sequence/cancellation groups and3355 old/new created-admission
comparisons on every target. Prior eight native-start process-death subcases remain
individually verified on every target. Source scans and Docker regressions pass.
Only the two full-product completion jobs fail; both actual logs say80/80 remain.

All four rootful Linux amd64+arm64 backend bundles pass18 aggregate checks,17 API
evidence phases and14 prior terminal commands. Exact synthetic inspect bytes are
base64-preserved with hashes and parsed equality. Required actual serialized GET
route/status/exchange/header traces cannot be empty. Native created/running/paused/
exited snapshots pass strict static policy. Qualified exact API absence, mixed
exists204→inspect404 Unknown, distinct wrong-label/no-adoption and changed binding
refusals pass. Raw error messages are never archived; safe fixed-schema summaries
and a body digest are retained. Explicit test-only administrator stop/removal
controls are separate from observer GETs. The native stop uses `timeout=0` and the
actual error-free inspect reports exited. This supplies no provider fallback.

Lifecycle reports do not self-report a source_commit. Their source attribution is
only the same-job digest-verified ZIP and explicit run→source mapping. Managed and
unmanaged reports in each bundle declare the matching independently checked
source. Exact-Git candidate archives and full-tree checks remain separate proof.

| Workflow | Push | Independent PR |
| --- | --- | --- |
| Actual native backend | [46853807352](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853807352) | [46853818128](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853818128) |
| Six native core/build/assembly | [46853807356](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853807356) | [46853818115](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853818115) |
| Docker/source regressions | [46853807208](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853807208) | [46853818175](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46853818175) |

To replay without network access, obtain the12 ZIPs listed in Proof092 using
authorized repository access. Keep the original bytes named
`github-actions-artifact-ID.zip` in one directory. In a normal checkout containing
this evidence and the tested source history, run:

```sh
python3 harness/evidence/092-verify-artifacts.py /path/to/zips
```

The verifier refuses optimized Python. It checks unique artifact roles and exact
six-target cardinality, native system/architecture, bytes/source/raw-state/trace
claims and preserved report equality. A private local Git view pins archive
comparison to5a7e45e. The exact raw PR commit object is preserved as bytes; its
SHA-256, Git commit OID and tree are verified, so GitHub's temporary PR merge ref
is not required for offline replay. The narrow -text attribute preserves those
bytes on Windows. Output: [092-artifact-replay.log](092-artifact-replay.log). A fresh single-branch
clone with no PR merge commit object or alternate object store also passes the
full replay after documentation checkpointdd69a79; exact scope/output are in
[092-fresh-clone-verification.json](092-fresh-clone-verification.json) and
[092-fresh-clone-replay.log](092-fresh-clone-replay.log).

Review089 covers early API design/native-stop source qualification. Review090
independently reproduced the initial empty-trace evidence gap and verified its
fix,3355-case historical function parity, recorder/protocol controls and six-target
compilation. The initial/final harness controls, two independent Go control
sources and exact hashes are retained. The later static proof review also closed
optimized-Python, source attribution, duplicate-target and offline merge-object
gaps. That reviewer did not independently execute or certify the hosted results;
these runtime/archive verifications are implementation-author validation.

API observations are snapshots, never native generation/custody or a stable-state
transaction. The locator fixture remains retrospective with
provider_order_qualified=false. No action barrier, prior-unknown request settlement,
provider recovery or public Podman Work/cleanup authority is admitted. Next split
per-mutation durable gates and qualify the native late-action/quiescence matrix.
Full VM/WSL2/portable trusted-app/PTY/full text/dependencies/network/real online-agent/
package/final-review gates remain mandatory. Goal ACTIVE; release BLOCKED.
