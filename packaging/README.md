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
Homebrew, WinGet and Linux package-manager artifacts are separate unfinished
requirements, not supplied by these scripts or the historical Homebrew template.
