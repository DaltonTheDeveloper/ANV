# Local installation and removal

These installers copy a supplied native candidate after SHA256 verification. They
do not download code, modify PATH, configure a cloud account, run a service or
touch private vault/original data. Use a verified matching-platform binary and
checksum from a trusted candidate manifest. Current full-product release remains
BLOCKED; development candidates do not imply completed backend/online support.

On Linux/macOS, choose an absolute owner-controlled prefix, commonly
$HOME/.local, and run:

```sh
bash packaging/install.sh /path/to/native/anv VERIFIED_SHA256 "$HOME/.local"
"$HOME/.local/bin/anv" version
bash packaging/uninstall.sh "$HOME/.local"
```

On Windows, run the reviewed local PowerShell script with an owner-controlled
prefix, commonly a directory below LocalAppData:

```powershell
.\packaging\Install-Anv.ps1 -BinaryPath C:\Downloads\anv.exe -Sha256 VERIFIED_SHA256 -Prefix "$env:LOCALAPPDATA\ANV"
& "$env:LOCALAPPDATA\ANV\bin\anv.exe" version
.\packaging\Uninstall-Anv.ps1 -Prefix "$env:LOCALAPPDATA\ANV"
```

Installation refuses existing binaries/receipts. Uninstall verifies the recorded
binary hash and exact target before removing only that binary and its receipt.
A modified binary or unsafe symlink/reparse target is refused for owner inspection.
Other files, encrypted vaults, keys and original data are retained, even if placed
under the prefix. Do not put credentials in a public executable directory.
Interrupted installation may leave its newly created file or lock; inspect that
exact transaction rather than deleting directories recursively.

Native CI tests install/version, overwrite refusal, tamper/removal refusal,
successful uninstall and retained unrelated/original/vault data on each target.
Homebrew, WinGet and final release packages remain unfinished requirements.
The historical Homebrew template is not a published or qualified formula.

## Offline Debian development candidates

`build_deb.py` builds a local `anv-development` package for Linux AMD64 or ARM64.
It requires Python3 and `/usr/bin/dpkg-deb`; it downloads and installs nothing.
Supply a matching native binary, its separately verified SHA256 and source commit:

```sh
python3 packaging/build_deb.py /absolute/anv-linux-amd64 VERIFIED_SHA256 amd64 SOURCE_COMMIT /absolute/new-candidate.deb
```

The output contains `/usr/bin/anv`, MIT license, third-party notices and explicit
development provenance. It contains no maintainer scripts, triggers, services,
configuration, keys or vault paths. Exact control/data inventory, bytes, modes,
root ownership labels and zero timestamps are checked before exclusive output
publication. Existing outputs are refused. A failed write may retain a partial
new file; never treat it as a successful package. Native execution and source
attestation are not proved by a checksum or ELF machine header; the package's
source field is explicitly a producer claim.

The native CI fixture builds twice, then installs, queries, runs the exact native
version and purges inside a new dedicated dpkg root/database/log outside the
checkout. Synthetic original/vault/unrelated files must retain bytes and native
identities. It never installs into the runner's system root. Failed fixture state
is retained. Run this only on a dedicated synthetic native Linux fixture host:

```sh
python3 harness/debian_package.py NATIVE_CORE_OUTPUT /absolute/new-evidence --install-fixture
```

This requires matching completed native-core output and passwordless fixture
sudo. Local deterministic archive/refusal and actual AMD64 extraction/version
controls pass; actual native AMD64/ARM64 package-manager install/purge CI remains
pending. The separate `debian-development-linux-*` Actions artifacts and successful
producer job are required before claiming that component. The readable JSON alone
is insufficient. No package has been published; full-product completion, other
Linux package formats, Homebrew/WinGet and final package reproducibility remain
unqualified. There is no automatic update, elevation or installation fallback.
