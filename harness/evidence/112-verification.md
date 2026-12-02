# Development component artifact proof

Tested source: eacea810daa22279080272da972ed2e8a15bf15e.
PR merge source: 9909c424a9fd285c613064507a9b178c77ae48b1.
Both full Git trees: 29182d74943771544c9a392fdabfb2e02dbefaa1.

112-publication-artifacts.json records 20 downloaded artifact ZIPs: six push
native core reports/build pairs, both native candidate assemblies, four normal
backend bundles and eight actual publication shards. The producer and standalone
offline replay pass all ZIP digests, internal checksums, exact Git source
archives, native target/required-test observations, six clean-build pairs and
byte equality across independent push/PR candidates. The six binaries equal the
earlier b60adf6 runtime bytes. No downloaded binary is executed.

The proof independently rereads original command stdout, exact case/Go success
markers and durations for all 64 cases, complete checkpoint membership,
canonical journals/native metadata, original exec receipts, full framing/output,
genuine EOF and dial/write counters. Every existing baseline capability remains
required. Four normal bundles retain their unmanaged/service lifecycle checks.
CPU-profile bytes also match their report metadata; no latency guarantee follows.

Download the 20 artifact IDs in the proof index into one directory, named
github-actions-artifact-ID.zip, then run:

```sh
python3 harness/evidence/112-verify-artifacts.py ZIP_DIRECTORY
```

The standard-library verifier reads historical validators and archive rules from
the pinned Git source. A private local clone pins source verification to the
tested tree; it makes no network request. The exact PR commit bytes are preserved
and their Git OID/tree checked, so the temporary PR merge object is unnecessary.
Use a repository clone containing eacea81 in its history. Optimized Python refuses.

A fresh single-branch clone at checkpoint
5d3708d50ef5a99bd1585756c364e0552dfac124 also passes. It had no alternates and no
temporary PR merge object before replay; 112-fresh-clone-replay.log preserves
the result. The full checkpoint SHA was checked against the root checkout.

Exact raw reports are stored as gzip with both stored and uncompressed SHA256
digests. The 159 selected product/test/build/workflow/contract/CI-input files in
112-operative-source-hashes.json match the tested source, digest
b131123149d17db7029052bef2fdddf5745c1f938526b91d24048bc4fe8f5177.
The later docs/evidence checkpoint has a different full source archive; artifacts
remain development candidates pinned to eacea81. No official package or release
is published. The scoped matrix passes; full faults/barriers/recovery/Work and
all 80 full-product gates remain pending.
