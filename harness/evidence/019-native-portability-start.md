# Native portability phase in progress — 2026-12-01

Before implementation, contract commit 4a67ed3 added 80 mandatory full-product
gates and changed readiness to BLOCKED. Cross-builds/mocks/Linux subsets cannot
satisfy the contract. Independent review 018 reproduced two Medium checker gaps;
7c6fbe7 fixed gate relabel/attack-set bypass and committed source freshness.
Follow-up hardening refuses optimized Python, dirty relevant source, and missing
typed native observations/candidate digests. Six gate-integrity unit tests pass.
This is checker validation, not native platform proof or final security review.

Implemented a native securefs abstraction preserving Unix no-follow/private
checks; Windows NtCreateFile/protected DACL/reparse/ADS/device/link checks;
macOS extended-ACL refusal; explicit private-directory initialization. Linux
private storage refuses unknown/DrvFS/9P/NTFS/FUSE permission substitutes rather
than treating WSL chmod as host-ACL proof. See docs/design/NATIVE_STORAGE.md.

Actual local Go 1.27.4 Linux amd64 results:
- make verify: PASS (race tests, vet, build).
- native_core.py linux/amd64: PASS actual CLI import/vault-init/list/doctor,
  ciphertext/original/ref checks, wrong-key/overwrite refusal and authority init.
- govulncheck v1.10.0 source scan with Go on PATH: no known vulnerabilities.
- Windows amd64/arm64 CLI builds and amd64 securefs test compilation succeed.
  These are cross-builds, explicitly NOT native Windows evidence.

Native workflow now targets six real OS/architecture runner labels, based on
GitHub's current hosted-runner reference:
https://docs.github.com/en/actions/reference/runners/github-hosted-runners
ubuntu-24.04/ubuntu-24.04-arm, macos-15-intel/macos-15,
windows-2025/windows-11-arm. Actual results are pending at this phase start.
The driver checks native system/architecture, translation and Go host architecture;
records candidate checksum, actual commands/results, runner and kernel. Passing
core smoke does not satisfy still-unimplemented lifecycle/backend/online gates.

Native Windows/macOS/WSL2 backend, online profiles, common dotenv/migration,
rotation/backup/recovery/injection, PTY/full patches, packages and final review
remain incomplete. Full-product completion CI is deliberately nonpassing until
all 80 gates have actual evidence. Ordinary progress jobs can pass independently.
Runner/account decisions are deferred by the owner; continue independent work.
No merge, release, external post or publication is authorized or performed.

## First native run and corrections

Run 46744904566 at f07c8ba: native Linux amd64 and arm64 core PASS; Windows
amd64/arm64 and Darwin amd64/arm64 FAIL. Native controls exposed the real issues:
Windows exclusive-create handles lacked read-attribute access for required
opened-handle metadata checks; those rights are now requested. Darwin /dev/fd
ls output did not expose actual file/directory ACL grants; native controls failed
both grant cases while private-mode bits remained. That implementation is replaced
with native descriptor-based fstatx_np/filesec/ACL APIs via Apple's system SDK.
Darwin now needs native cgo builds; API-less cross-builds fail closed, not mode-only.
Revised native acceptance is pending; no success is inferred from these fixes.
Native driver also pins GOOS/GOARCH, clears GOFLAGS, checks actual ELF/Mach-O/PE
machine type, and refuses optimized Python to prevent emulated candidate claims.
