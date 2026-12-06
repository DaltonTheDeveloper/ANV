# Native approved npm controls passed on AMD64 and ARM64

Both fresh manual jobs passed at exact source
`93e985ab1ef64199169c92af32ab154c7098a3b6`. Only each job's one public receipt
was downloaded, bounded and parsed once. No private npm log, package archive,
SDK/image/source payload or prior canceled-run artifact was read.

| Architecture | Run / job | Artifact / ZIP bytes | ZIP SHA256 | JSON SHA256 |
|---|---|---|---|---|
| AMD64 |47371459638 /145175149059|15858104054 /1259|`b1f9f1bbff27c412f67d72593e2b0d9c05ad0d3a00ff770ef4705f529f38588b`|`b440e143e861d59f4c92e63e8a2dc5a3d231008b2ffc0e0f4f18b4fdc1ce7267`|
| ARM64 |47608507973 /145952588517|15970631365 /1258|`cf1bb2d358de2561c43efb6640ca9d4b3870b61760e6f1cda3a9cb511d087ff5`|`bd4647d81bb959deb843374aa06720ad53ab6d5920a327b00834cc3a5c9026ae`|

Each ZIP contained only `public-npm-acceptance.json`, exactly 2714 bytes.
Archive size/hash matched GitHub API pins before extraction. Duplicate keys,
unknown fields, wrong types/classifications/cases, bad hashes, inconsistent last
command, nonunique transaction IDs or incorrect patches would refuse. Parent
confirmed final AMD64 success; ARM64 build 6, guarded execution 7 and upload 8 were
independently observed successful via job-step metadata. Other ARM jobs skipped
as the selected mode requires.

| Case on each architecture | CLI status | Patch | Receipt facts |
|---|---|---|---|
| Default install/test |0|empty, SHA256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`|dual EOF/wait, guarded result after cleanup, synthetic originals retained|
| Explicit scripts/test |0|342 bytes, SHA256 `a12f697d69785d50592e29213a09c7cf4d467a06bb5892add6bb3791e65c89b0`|exact install/pretest hook patch, same EOF/cleanup/retention facts|
| Empty-cache refusal |0|empty, same empty SHA256|fixed producer requires actual npm ENOTCACHED, then normal guarded completion|

AMD64 runtime transactions, in the order above:
`f0300787dabe0b0d3de1559371396db8`,
`baa1e8620c361937f8e27120406a94aa`,
`c7a43a4c0501bee79362eaa9427f3112`.

ARM64 runtime transactions:
`15f39c8a05e90b4863a5a9a9c034041e`,
`3a1d325c5e755b5daabf945e0047f94e`,
`49d8ef0670d21534faf19af242e7bfa0`.

The successful pinned producer enforces exact unique LF-framed per-case
markers and the genuine final zero-status CLI footer before publication. Raw
streams stayed private and were not independently reopened here. Retention is
the synthetic selected-source/environment byte/native-identity comparison;
positive guest tests probe generated synthetic Linux project/vault/key paths
and project/host environment names. These are bounded component facts, not real
credential or cross-platform host-path access tests.

Both receipts explicitly withhold provider authentication, actual model
execution, host project/dependency execution, runtime image pull, VM/no-share
qualification, general recovery authority and full-product completion. Canceled
ARM run 47372104884 remains unqualified. No rerun or source edit was needed.

Per-architecture exact public summaries:

- `anv93e-node-amd64-public-acceptance.json`, SHA256
  `869a9ab78faf172a865eb06ed2db7e69f059e882af7813687fdfa39482edafdb`.
- `anv93e-node-arm64-public-acceptance.json`, SHA256
  `11b4be209b4fbc4f8aaf2934ebc2de525253347f08a1d29b6c24c320a7b713fb`.
