# Local installation and removal

The owner-binary installers copy a supplied native candidate after SHA256 verification. They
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
WinGet and final release packages remain unfinished requirements. Homebrew local
development artifacts pass both native Mac install/test/normal-uninstall workflows at their recorded source (see [native package results](../harness/evidence/202-macos-native-package-results.md)); final release packages remain unqualified.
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
controls pass. Source31a74a6 actual native AMD64/ARM64 isolated install/query/version/
purge receipts pass original archive/source/command verification; this is a package
component, not a full-product native gate. The separate `debian-development-linux-*`
Actions artifacts and successful
producer job are required before claiming that component. The readable JSON alone
is insufficient. No package has been published; full-product completion, other
Linux package formats, Homebrew/WinGet and final package reproducibility remain
unqualified. There is no automatic update, elevation or installation fallback.

## Local Homebrew development artifacts on macOS

Create a deterministic archive and static local-file formula from a matching
native macOS candidate and independently verified digest:

```sh
python3 packaging/build_homebrew.py /absolute/anv-darwin-arm64 VERIFIED_SHA256 arm64 SOURCE_COMMIT /absolute/new-output
```

Use `amd64` for an actual Intel candidate. The builder never executes its input.
It checks bounded held regular bytes, SHA256 and a thin Mach-O64 architecture
header, then creates a fixed archive containing the binary, license, notices and
development metadata. Those labels are not native/source attestation. The generated
formula refers only to the exact local archive URI/SHA; its URI is host-bound and
must be regenerated when moving the archive. No published tap, release URL,
service, credential or account is supplied. Existing outputs refuse; interrupted
new outputs may remain for inspection.

Actual install/test/remove acceptance requires a disposable native macOS fixture
with completed native-core output, cached native Homebrew/Ruby and sandbox-exec.
The CI launcher explicitly provisions and retains a new disabled-login, non-admin
local test account and a fresh offline custom prefix. This is privileged fixture
administration; run it only on a dedicated acceptance runner, using a trusted
Python and clean matching-source checkout:

```sh
sudo -n /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
  "$(command -v python3)" harness/homebrew_fixture.py NATIVE_CORE_OUTPUT \
  /absolute/new-evidence --provision-local-user
```

It captures exact Git-matched read-only fixture source/native inputs, clones the
cached Homebrew commit through a local file transport without shared Git objects,
and copies pinned cached Ruby/bundle files with internal links only. It modifies
ownership only on its new prefix/home/evidence. The runner's installed Homebrew
and caches are retained. A fresh UID/name, disabled login, dedicated private primary group, exact kernel supplementary-group checks and
root sudoers-denial query are required. It drops all supplementary privilege,
scrubs environment/stdin/descriptors and executes the fixture as that user.

The supported `HOMEBREW_AVOID_NESTED_SANDBOXING` option is used only under the
mandatory outer sandbox, actual non-admin user and custom prefix. Native probes
must establish recognition, nested detection and Ruby/prefix/repository resolution
inside the fresh copy. A harmless actual sudo denial runs separately outside the
policy so the policy cannot mask sudo entitlement. No Homebrew command runs
outside it, and no inner-sandbox patch or default-prefix fallback exists.

The fixture refuses existing ANV targets and creates a unique local tap without
fetching a remote. All Homebrew commands inherit a mandatory Internet-denial OS profile
with only private temporary-tree Unix IPC allowed. IPv4/IPv6 loopback positives
and refusals, startup, private IPC exchange, and outside/prefix/alias/parent-path
bind/connect controls must pass. A short canonical private base avoids Darwin's
Unix socket path limit; the fixed profile receives it as a separate parameter.
Isolated HOME/cache/temp/logs, disabled update/analytics/cleanup/upgrade/autoremove,
and recognized fixed configuration prevent ambient setup becoming an install
fallback. Missing cached prerequisites or unsupported sandboxing refuse. There
is no online, force or generic cleanup fallback. Installed bytes/version and
`brew test` must pass; then only the owned new keg/tap are removed, and previous
formula versions/synthetic original metadata must remain. Failure retains state.
System Homebrew and the host remain trusted.

Local inert-header archive/URI/refusal and copied-cache refusal controls pass.
Original source90 ARM64 policy controls pass, then installation fails when
Homebrew applies a nested sandbox. The new custom-prefix/user implementation
requires fresh actual AMD64/ARM64 native acceptance; it is not a package pass.
Homebrew/Ruby/macOS execution and account provisioning were NOT run on this Linux
workspace. This profile is package-test administration,
not ANV macOS agent/backend or native secret-injection admission. Final
distributable formula/bottle, signing/publication and full-product gates remain
unqualified.

## Trusted Linux worker administration

The separate [worker installer](../docs/WORKER_INSTALL.md) creates a dedicated
restricted SSH/systemd service and protected worker configuration/state. It
requires explicit root administration, a supplied matching binary/digest,
already-local immutable Docker image and transport PUBLIC key. Optional online
setup takes only a separately pinned public network policy. The owner transport
seed, provider authentication, project vault and original dotenv are excluded.

This is a fresh Linux/systemd Docker setup path, not VM/no-share/WSL2 provisioning
or automatic privilege elevation. Existing resources and uncertain outcomes
refuse and remain for inspection. Actual native Linux AMD64 and ARM64 installation-to-owner-profile/check pass
at their recorded8824/ef2668c sources. No uninstall, guard recovery, VM or full-product claim
follows from service activation. Normal owners continue using the native binary installers
above and the pinned worker profile described in the guide.
