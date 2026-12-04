# Reproduce the native kernel checkpoint

Application/harness source: `2d69d6dc22f9d1a424100e4a9ddd6e27afd9e10d`.
Read055-native-kernel-hosted.json for all run/job IDs, failures and scope;
056-native-kernel-artifact-verification.json records ten downloaded ZIP digests,
six native reports, clean native build pairs and binary checksums. The PR native
run uses its own merge snapshot `a4014c94e629149cb8a8667bd79f07bb05252195`;
its source marker is verified separately against the same exact committed tree.
Both revisions have full Git tree `cc26f1e2760ec2ec6803d89ab3290281ffecfcdb`.
Both runs' six binaries match.
These are development candidates, with no full-product completion or publication.

Use a trusted checkout containing source2d69d6d, Git and Python3. Download
each artifact ID from056-native-kernel-artifact-verification.json into a new
directory as `github-actions-artifact-ID.zip`. GitHub Actions' artifact UI or an
already authorized GitHub CLI can download them. For example, substitute an ID
listed in the JSON and your new directory:

```sh
gh api repos/DaltonTheDeveloper/ANV/actions/artifacts/15565569622/zip > ZIP_DIRECTORY/github-actions-artifact-15565569622.zip
python3 harness/evidence/056-verify-artifacts.py ZIP_DIRECTORY
```

The verifier performs no network calls, executes no downloaded binaries and
extracts no binary or backend archive onto the host. It checks ZIP service
digests, internal checksums, exact Git source, uncached executed native markers,
the two builds per target, cross-run binary equality, and actual kernel/control/
lifecycle observations. Source verification uses temporary source archives and
the existing canonical assembler verifier in a temporary local clone pinned to
source2d69d6d. It does not change your branch or require the ephemeral PR merge
object; the recorded equal full tree supplies both archives' blob/mode checks.
GitHub can expire artifacts; retained
reports/digests remain historical evidence, and missing ZIPs require a new CI run
at the same source rather than invented byte proof.

For a new actual privileged run, follow docs/design/PODMAN_SERVICE.md's managed
fixture and lifecycle commands on a disposable native Ubuntu24.04 amd64 or arm64
host. That requires its fixed trusted Podman4.9.3/runtime/seccomp dependencies,
cgroup-v2 freezer/resource support and explicit test-administrator sudo. Use only
generated public inputs. The product never invokes sudo; do not point the fixture
at an owner engine or project. A new run proves its own source, not historical
results. Native macOS/Windows/WSL2, rootless/VM and online sessions remain separate
mandatory gates.

Local final validation: `make verify` with Go1.27.4, then
`python3 harness/test_completion.py`, `python3 harness/test_source_archive.py`,
`python3 harness/completion.py` and `git diff --check` pass. The explicit
`python3 harness/completion.py --require-complete` returns1 with all80 gates pending.
The initial combined module-style unittest invocation failed to import
`completion`; the corrected direct-script invocations pass9+1 tests. Its failed
log and corrected logs are retained in054. Local Docker still lacks freezer;
there is no local privileged Podman or VM/online claim.

Imported native JSON and job logs retain their exact bytes. The narrowly scoped
root .gitattributes entries preserve Windows CRLF and timestamped blank-line
whitespace; they do not change whitespace checks for product code or other files.
