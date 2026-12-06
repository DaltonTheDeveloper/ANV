# Reproduce the authenticated lifecycle checkpoint

Source `b28f95a55224684819b9eb9b9aef229a4b9c7d79`; independent PR merge `2d90e86a5356cd657a50ea4806b15faa5a403a73` has the same full Git tree
`296dae03e8326b67177fd57bc9cbe6d473729c6f` and a separately verified source marker.061 records actual jobs,
observations, review and failed626provenance.062 records ten ZIP digests, six
native reports/build pairs and cross-run binary equality. Full release is BLOCKED.

Use a trusted checkout containing sourceb28f95a, Git and Python3. Download the ten
artifact IDs in062-authenticated-lifecycle-artifacts.json into a new directory,
each named github-actions-artifact-ID.zip. Use GitHub Actions' artifact UI or an
already authorized GitHub CLI, for example:

```sh
gh api repos/DaltonTheDeveloper/ANV/actions/artifacts/15570045905/zip > ZIP_DIRECTORY/github-actions-artifact-15570045905.zip
python3 harness/evidence/062-verify-artifacts.py ZIP_DIRECTORY
```

The offline verifier performs no network calls, runs no downloaded binary and
extracts no binary/backend archive onto the host. It checks digests, internal
checksums, exact Git blob/mode sources, uncached executed native markers, all six
clean build pairs/cross-run binaries and the actual resource/kernel/lifecycle
observations. A temporary local clone pins the historical source independently
of the caller's current branch. Artifact expiry requires retained ZIPs or a new
source-matched CI run; reports cannot manufacture missing byte proof.

For actual privileged reproduction, follow docs/design/PODMAN_SERVICE.md's managed
discovery and lifecycle instructions on a disposable native Ubuntu24.04 amd64 or
arm64 host. Use pinned trusted Podman4.9.3/runtime/seccomp dependencies, cgroup-v2
resources/freezer, Go1.27.4, Python3 and explicit test-administrator sudo. New
managed discovery now includes the source-free direct lifecycle before the
original controls. Supply no owner project/auth input and use fresh output paths.
An unknown mutation retains the exact fixture and fails; never remove markers or
profiles blindly. Product ANV never invokes sudo. No VM/WSL2/online proof is implied.

Local make verify (race/vet/build), nine completion-harness and one source-archive
test pass. require-complete returns1 with all80full cells pending. Imported native
JSON retains exact bytes, including Windows CRLF via narrow .gitattributes entries;
job log text is explicitly whitespace-normalized separately from ZIP digests.
