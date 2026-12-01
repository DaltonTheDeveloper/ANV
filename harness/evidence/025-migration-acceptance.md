# Migration and signed source projection: actual partial acceptance

Application/native driver source: `c09cc9d8d1ea6003c68f2ce1592246f65bed4593`.
All test inputs, keys, values and host files were disposable synthetic fixtures.
This is implementation-author verification, not independent certification or
full-product completion. All80 mandatory gates remain incomplete.

## Implemented and checked

Copy-only V3 migration creates an authenticated encrypted byte-exact original
archive, canonical encrypted values, fresh authority and a final authenticated
completion record. Original identity/content is checked before and after inert
public output publication. Missing/corrupt archive/vault/commit/authority refuses
names/refs/use/backup/rotation/projection. Backup and new generations retain the
raw archive; recovered generations get new keys and authorities. V1/V2 formats
remain supported without silently downgrading V3.

Owner `project-stage` authenticates the source-root policy and rejects the known
original path/native identity, exact raw copies and private-root overlap. Checks
use the exact opened file/bytes copied. The private fingerprint stays private.
V2 snapshot manifests have a domain-separated Ed25519 attestation.
`project-work` requires the separately trusted owner public key and digest and
refuses legacy V1 snapshots. Neither owner key/policy nor host directory goes to
the agent. Legacy `stage`/`work` remain explicitly separate and lack that policy.

Local Go1.27.4 `make verify` passes race tests/vet/build. Tests cover raw
BOM/CRLF/comments/multiline equality and value parsing, wrong-key/missing/corrupt
object refusal, encrypted backup/rotation/recovery, original bytes/native identity/
mode/mtime retention, source replacement/change/cancellation/publication failure,
geometry/overwrite/path refusal, renamed original/copied raw exclusion, wrong
authority/forged signature and legacy snapshot downgrade refusal. A further
receipt/selected-value/partial-generation Use regression is added alongside this
report and locally race-tested; it was not in the c09cc9d CI run.

## Actual native and Docker results

[Native run46759296204](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46759296204)
passes all six actual Windows/macOS/Linux amd64+arm64 jobs and candidate assembly.
Each job executes native Go tests/vet, builds twice with separate empty caches,
verifies actual executable machine type, and executes that built CLI's migration,
archive-preserving lifecycle, signed projection, key-file and installer checks.
The independently scheduled PR native run46759304930 also passes all six.
See the saved API job records, artifact metadata and local native driver report
in025 JSON files. No WSL2/backend/online result follows from this native core proof.

[Verify run46759296405](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46759296405)
passes Linux/macOS race/vet/build/source vulnerability checks, contract integrity,
actual Linux Docker isolation/workspace and development artifact creation.
Only `full-product-completion` fails, deliberately, because80 gates are incomplete.
The downloaded real Docker job log contains the exact migrated signed-projection
edit/test/patch/original-retention marker plus original workspace, multiline
injection refusal, baseline/fixed signal and container/memory-volume cleanup
controls. The marker file records the full downloaded log's SHA256 and job ID.

The migrated workflow uses an unhidden LF `config.env` and its readable exact
copy, refuses both at staging without output, refuses a legacy snapshot, then
executes the signed selected source. The actual program edits source, runs the
Go test successfully and yields a review patch. The host original/source stay
unchanged; the existing probe checks absent host paths/project environment,
network denial against a reachable control, nonroot/capability/NNP/read-only and
memory filesystem constraints. This is a generic offline program, not an online
Codex/Claude session or the entire required attack matrix.

## Actual different-filesystem and write-failure control

`025-migration-cross-filesystem-linux.json` records a successful native Linux
candidate run with source on `/dev/shm` (tmpfs device26) and private destination
under `/tmp` (overlay device27), not two names on the same filesystem. The exact
original inode/bytes/mode/mtime survive; owner doctor passes and original
projection refuses. A real kernel `RLIMIT_FSIZE=0` write failure returns refusal,
preserves the original and publishes no completion/public file. It is not a
physical disk-full, injected fsync or power-loss test.

The candidate hash matches the c09cc9d local native report. The new cross-filesystem
driver was an uncommitted achievable follow-up at execution, so its record
honestly sets `source_checkout_clean=false` and pins the driver's exact SHA256.
That driver is committed with this report. Linux native CI now runs it on both
architectures from a clean checkout and assembly requires its source/binary/
driver hashes and successful controls. Those added CI steps require their own run.

Reproduce from a clean branch with native Go1.27.4, Python3.12, Git and the native
build shell/tool prerequisites described by `harness/native_core.py`:

```sh
python3 harness/native_core.py linux/amd64 NEW_NATIVE_OUTPUT
python3 harness/migration_filesystems.py NEW_NATIVE_OUTPUT/anv /dev/shm /tmp NEW_LOG.json --with-fsize-failure
make verify-isolation   # Linux Docker with effective seccomp/freezing required
python3 harness/completion.py --require-complete  # must refuse while incomplete
```

Use each actual native target for the core driver. WSL2 additionally requires
an actual WSL2 kernel/native host architecture and supported Linux-private storage;
that driver's core result alone is still not complete WSL host/VM isolation proof.
For a cross-filesystem test elsewhere supply two actual owner-controlled volumes.
`--with-fsize-failure` requires Unix resource APIs. Missing volumes/capabilities
are prerequisites, not passing or skipped full-product assertions.

## Current interruptions and remaining scope

The delegated review turn stopped with: “This content was flagged for possible
cybersecurity risk.” It supplied no specific code finding or further diagnostic.
New-phase independent review is incomplete; earlier review018/022/024 scope is
unchanged. This diagnostic concerns this reviewer interruption and does not
establish the cause of the owner's earlier reported policy notices. Achievable
implementation and actual testing continued; no release gate was waived.

GitHub metadata and job logs work, but this Cloud's HTTP proxy CONNECT to
`productionresultssa0.blob.core.windows.net` returns403 for current artifact ZIP
redirects. Service artifact SHA256 values are recorded as service metadata, not
locally verified ZIP hashes. CI assembly verifies its downloaded native inputs;
local current artifact ZIP/internal checksum and cross-host binary comparison
are pending. Reproduce retrieval with `gh run download 46759296204 --dir NEW_DIR`
once the runtime can reach the normal authorized artifact redirect. Do not reuse
a zero-byte/partial failed download. Historical c01348d verified downloaded
artifacts in023 do not establish c09cc9d download verification.

Remaining: other native-volume/fault/power-loss cases, explicit policy rebind and
multiple-original handling, independent review, portable trusted-app injection,
common Docker/Podman native/VM setup/capability/recovery, PTY/full text operations,
network/dependency installation/separate limited auth and actual online agents,
WSL2/full native attack matrix, package-manager artifacts and final source-matched
reproduction/review. No merge, publish, tag or external announcement is authorized.
