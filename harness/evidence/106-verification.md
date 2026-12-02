# Reproducible development component proof

Tested source: b60adf64f445e7c31ddbd585bbd05c8467049d8a.
PR merge source:655de602ded13c2cc479ee72d9ca245cbeeb0fc8.
Both full Git trees:962523abe4c3c5407e6ea6e1ec318de30063e0ff.

106-tool-stream-artifacts.json verifies12 downloaded ZIP digests, their internal
checksums and exact Git source archives: six native push reports/build pairs,
both native candidate assemblies and four actual backend bundles. All six
native binaries match between independent push/PR hosts and native clean-build
pairs. Additional local Linux native/two-empty-cache builds match SHA256
7272f0e8920fdbcfec995b8dae08cb0c3569413f4b61738028d8f7122ad5288e.
No downloaded binary is executed.

Each native report requires the recorded full test groups, seven new publication/
stream groups,3355created-policy differential cases and all eight native-start
death boundaries. Actual tool parity, basic order, both scoped fault cases and
prior API/native lifecycle controls are revalidated from all four backend ZIPs.
CPU bytes match their report metadata and preserved105samples. Exact PR commit
bytes have SHA2568780c3e6bbe19c639cf894ddedca117c7e50c42f63a958e4e590f062fb80a736;
their Git OID and tree are checked without needing the temporary PR ref.

Download each artifact ID in106-tool-stream-artifacts.json into one directory,
preserving the name github-actions-artifact-ID.zip, then run:

```sh
python3 harness/evidence/106-verify-artifacts.py ZIP_DIRECTORY
```

This standard-library verifier uses local Git only, verifies historical source
in a private clone pinned to the tested commit, and refuses optimized Python.
It checks all12 unique IDs/role cardinalities, exact targets/native observations,
raw report copies, checksums, source and byte equality. It can replay after this
checkpoint changes docs/evidence because its source stays pinned to b60adf6.
The checkpoint's complete archive differs from the tested archive. The154
operative product/test/build/workflow/contract/CI-input files remain identical
(106-operative-source-hashes.json, digest
80d0f6229d57e62c74c0c858d0a492b7bb89b12b54e61adaf68fb249e3958714).

Producer and offline replay logs are preserved. A fresh single-branch clone at
checkpoint400194fef380542bcaab51b6edfdf24c3190063c also passes, with the PR merge
object absent and no alternates before replay;106-fresh-clone-replay.log records
the result. This proof qualifies the scoped development component,
not full provider faults/barriers/recovery/public Work or full-product release.
All80 full-product requirements remain pending. No merge/publication is authorized.
