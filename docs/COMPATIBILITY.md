# Required compatibility and current evidence

Every row is mandatory. A core PASS is not an advertised complete-platform gate.
Full-platform requirements also include migration, portable injection, complete
backend/VM/agent attack matrices, install/uninstall/packages and final review.

| Native target | Core/lifecycle/migration/projection/installers at b3b022a | Full required product gate |
| --- | --- | --- |
| Linux amd64 | PASS on ubuntu-24.04 | Incomplete |
| Linux arm64 | PASS on ubuntu-24.04-arm | Incomplete |
| macOS amd64 | PASS on macos-15-intel, native SDK ACL API | Incomplete |
| macOS arm64 | PASS on macos-15, native SDK ACL API | Incomplete |
| Windows amd64 | PASS on windows-2025, native DACL/reparse checks | Incomplete |
| Windows arm64 | PASS on windows-11-arm, native DACL/reparse checks | Incomplete |
| WSL2 amd64 | Not yet executed | Incomplete |
| WSL2 arm64 | Not yet executed | Incomplete |

Evidence050–051 records actual six-native runs46792620981/46792628196, two clean
builds per target, Linux cross-filesystem controls, canonical source verification
and matching binary checksums across independently scheduled native hosts.
Current combined ZIPs were downloaded through the GitHub connector and their
service digests, internal checksums, exact Git source and six binary pairs verified. No emulation or cross-build
stands in for another OS; full native/backend/online gates remain incomplete.
Online Codex/Claude/generic PTY sessions and the full Podman/native VM matrix have not
passed their required matrix. Docker Linux offline evidence exists, but does not
verify any other platform/backend. No Docker Desktop purchase is required by the
design; open-source Podman/VM alternatives still need equivalent real tests.

Controlled rootful Podman4.9.3 service provisioning and synthetic discovery pass
actual Linux amd64 and arm64 (evidence045), including readiness, normal/forced
supervisor lifecycle and the recorded fixture's effective controls. Bounded
independent implementation review044 is complete. Production Podman workspace
selection/admission, common recovery, rootless and native VM paths are unfinished.
The staged metadata parser and ready administrator service do not admit Work/Trusted.
Read-only request-bound Unix API checks pass on both native Linux architectures
at b3b022a (bounded review049, actual050). Other native targets compile/test its
portable syntax/refusal paths; no privileged service support is claimed there.
Host-trusted kernel workspace measurements and mutating API integration remain
pending before Podman workspace admission.
Optional Docker workspace journals/recovery pass actual hosted tests; native
private-state/process-death lease and packaged CLI checks pass all six targets.

Private Linux/WSL vaults must use known local POSIX filesystems; DrvFS/9P/NTFS/FUSE
mode substitutes refuse. Native Windows requires real DACL support. Native macOS
builds require cgo/system SDK; API-less cross-builds refuse private storage and
must not be packaged as usable macOS candidates. Build prerequisites differ from
runtime dependencies: ANV itself needs no account, telemetry or cloud service;
optional online agents necessarily use separately provisioned provider accounts.
