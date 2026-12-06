# Inspect native candidate evidence

The six native jobs retain their original full `native-core-*` uploads. The
original candidate assembler still downloads those full uploads and verifies all
six complete source archives and native build pairs. Supplementary artifacts
make review possible through a reader limited to32MiB per download; they do not
replace the full packages or grant release readiness.

Each `native-inspection-<os>-<arch>` ZIP contains the original native report,
metadata, checksum tables and one candidate binary, with a canonical SHA256/size
index. Linux includes its original cross-filesystem report. The producer compares
the actual CLI and both clean-build binaries before emitting the one copy. An
offline reader can inspect that copy and the recorded checks, but cannot repeat
the three-copy comparison from this supplementary ZIP alone.

Linux/amd64 also uploads `native-source-000` through the last indexed part, each
containing one16MiB-or-smaller compressed-source chunk. All Git source, including
committed evidence, stays in the source archive. No archive is shortened to make
the download fit. Six-target verification compares raw TAR size/SHA256, permitting
host gzip-header differences. It reconstructs and Git-verifies the complete
Linux/amd64 compressed archive; the other five raw-TAR declarations are checked
for agreement, not independently reconstructed by this path. The original full
assembler retains that independent six-archive check.

## Download and pin inputs

Use the official GitHub Actions artifact API for the exact native workflow run.
Record artifact ID, run/head commit, size and the API's `sha256:` digest, then
download each original ZIP. Supply the64hex digest without the prefix below.
Do not derive an expected digest from the downloaded content or its own index.
Fetch the actual workflow checkout commit into a local Git repository, and
confirm its full tree matches the reviewed PR source before inspection. A PR
workflow checkout can be a synthetic merge commit.

Create `bundles.json` with exactly these six keys. Replace every placeholder
with a local original ZIP path and its externally obtained API SHA256:

```json
{
  "linux/amd64": {"zip": "linux-amd64.zip", "api_sha256": "API_SHA256"},
  "linux/arm64": {"zip": "linux-arm64.zip", "api_sha256": "API_SHA256"},
  "darwin/amd64": {"zip": "darwin-amd64.zip", "api_sha256": "API_SHA256"},
  "darwin/arm64": {"zip": "darwin-arm64.zip", "api_sha256": "API_SHA256"},
  "windows/amd64": {"zip": "windows-amd64.zip", "api_sha256": "API_SHA256"},
  "windows/arm64": {"zip": "windows-arm64.zip", "api_sha256": "API_SHA256"}
}
```

Create `parts.json` with every indexed Linux/amd64 source-part ZIP, in exact
000..last order, using that part artifact's own external API SHA256:

```json
{"parts": [
  {"zip": "native-source-000.zip", "api_sha256": "API_SHA256"},
  {"zip": "native-source-001.zip", "api_sha256": "API_SHA256"}
]}
```

The two rows illustrate the format; actual count comes from the authenticated
index. Missing, reordered, duplicate, extra or changed chunks refuse. File paths
are local and relative to the command's working directory.

```sh
python3 harness/native_inspection.py verify linux-amd64.zip API_SHA256 linux/amd64 CHECKOUT_COMMIT --repo /path/to/ANV
python3 harness/native_inspection.py source linux-amd64.zip API_SHA256 linux/amd64 CHECKOUT_COMMIT /path/to/ANV parts.json
python3 harness/native_inspection.py six CHECKOUT_COMMIT /path/to/ANV bundles.json parts.json
```

Use normal Python, not `python -O`; optimized execution is refused. The verifier
reads data only: it never executes the candidate or extracts archive members to
paths. Source reconstruction uses an exclusive temporary file. Git object type,
each tracked blob/mode, source marker, closed membership, TAR framing and metadata
are checked against the explicitly supplied commit, which need not equal HEAD.

## Bounds and scope

Core payload is at most30MiB, each ZIP at most32MiB, each member at most16MiB,
and source compressed/expanded bytes at most256MiB each. Up to16 source chunks
are allowed. Flat regular stored/deflated ZIP members only; links, encryption,
duplicate JSON/ZIP members, unknown inventory, sparse/special TAR entries,
unknown PAX extensions and nonzero TAR tails refuse. Bounds fail closed; an
oversized or partial supplementary upload is not qualification. Original full
upload occurs before supplementary preparation, preserving available evidence.

`DEVELOPMENT_NATIVE_INSPECTION_ONLY` is a transport/checking scope. Native runner
claims remain CI evidence, not an independent hardware attestation. A passing
supplementary check does not establish WSL2, desktop VM backend isolation, real
online agents, full cancellation/recovery, final package reproduction, or any
missing full-product gate. See [completion contract](../harness/COMPLETION_CONTRACT.json)
and [release gate](../RELEASE_GATE.json).
