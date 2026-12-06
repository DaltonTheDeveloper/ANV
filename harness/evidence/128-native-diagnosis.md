# 128 native guest-mount refusal identified

At source `05fe379891d69bd69c9fc2fe03a7b72b9e32adfa`, both actual native
Linux AMD64/ARM64 jobs again pass their root primitive suite, then refuse the
synthetic capability check with:

```text
ANV: guard refused: reviewed workspace original guest mountinfo
```

[Push run46978476984](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46978476984).
Both jobs fail; both producer reports retain qualification=false and cases=[].
No21-case project workload executes. No guard/policy/success/cleanup condition
was changed by the49 diagnostic substitutions independently reviewed127.

| Target | Artifact | Original ZIP SHA256 |
| --- | --- | --- |
| LinuxAMD64 |15659425407|`9d8ec906c15eeeb3727cff57b13eaf5b7e073fa934fe502072545bdf5c74de89`|
| LinuxARM64 |15657679299|`761c18418c7ffddd9c4e435613b30aecd14e499627be9fd06c29aab085eae81b`|

Original3-member ZIPs:128-diagnostic-{amd64,arm64}.zip. Decoded reports and
metadata:128-diagnostic-results.json. ZIP digests, exact source/driver and root
primitive-log hashes were verified locally. No downloaded executable was run.
Temporary provider download links are not published.

The constructor, original daemon binding, original host tmpfs metadata and
initial process/group setup reach the guest mountinfo check. Later current-state
kernel-freezer/correspondence checks have not run successfully in this new flow.
Post-failure resources were not independently snapshotted by this driver, so
failure-time cleanup is unqualified. Root primitive positives remain separate
synthetic filesystem/own-handle component controls, not Docker runtime proof.

The exact refused read/parser predicate is still unknown. Do not infer that the
hosted runtime is insecure, that all metadata is equivalent, or that a parser
constraint should be dropped. Next expose the bounded specific predicate,
reproduce actual source-shaped mount metadata under the controlled synthetic
fixture and verify its effective protection before selecting a correction.
Preserve private guest mounts, original held custody/namespace-local IDs,
bounded tmpfs, UID/caps/seccomp, strict absence/error handling and cleanup.

Fresh ordinary regressions at05fe379 are still in progress at this checkpoint.
All corresponding55a24c5 ordinary regression jobs passed, including all four
publication shards; original failed acceptance attempts127 remain preserved.
This status/evidence-only checkpoint changes no operative source and uses
`[skip ci]` to allow existing jobs to finish without cancellation. Current
full-product release remains BLOCKED/all80 pending; goal ACTIVE. No merge or
publication is authorized.
