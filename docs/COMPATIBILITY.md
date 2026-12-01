# Required compatibility and current evidence

Every row is mandatory. A core PASS is not an advertised complete-platform gate.
Full-platform requirements also include migration, portable injection, complete
backend/VM/agent attack matrices, install/uninstall/packages and final review.

| Native target | Core/lifecycle/migration/projection/installers at feabfd6 | Full required product gate |
| --- | --- | --- |
| Linux amd64 | PASS on ubuntu-24.04 | Incomplete |
| Linux arm64 | PASS on ubuntu-24.04-arm | Incomplete |
| macOS amd64 | PASS on macos-15-intel, native SDK ACL API | Incomplete |
| macOS arm64 | PASS on macos-15, native SDK ACL API | Incomplete |
| Windows amd64 | PASS on windows-2025, native DACL/reparse checks | Incomplete |
| Windows arm64 | PASS on windows-11-arm, native DACL/reparse checks | Incomplete |
| WSL2 amd64 | Not yet executed | Incomplete |
| WSL2 arm64 | Not yet executed | Incomplete |

Evidence029 records actual six-native runs46765412568/46765423910, two clean
builds per target, Linux cross-filesystem controls, canonical source verification
and matching binary checksums across independently scheduled native hosts.
Current local combined artifact ZIP verification is blocked by a blob proxy403;
service metadata alone is not a verified local ZIP. No emulation or cross-build
stands in for another OS; full native/backend/online gates remain incomplete.
Online Codex/Claude/generic PTY sessions and Podman/native VM isolation have not
passed their required matrix. Docker Linux offline evidence exists, but does not
verify any other platform/backend. No Docker Desktop purchase is required by the
design; open-source Podman/VM alternatives still need equivalent real tests.

Private Linux/WSL vaults must use known local POSIX filesystems; DrvFS/9P/NTFS/FUSE
mode substitutes refuse. Native Windows requires real DACL support. Native macOS
builds require cgo/system SDK; API-less cross-builds refuse private storage and
must not be packaged as usable macOS candidates. Build prerequisites differ from
runtime dependencies: ANV itself needs no account, telemetry or cloud service;
optional online agents necessarily use separately provisioned provider accounts.
