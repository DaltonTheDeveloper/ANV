# Core start — 2026-12-01

Official go1.27.4 linux/amd64 archive verified against go.dev metadata SHA256
7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840.
Compiler path in this executor: /workspace/scratch/toolchain/go/bin/go.

`make verify GO=/workspace/scratch/toolchain/go/bin/go`: PASS (race tests,
vet, trimpath build). Parser tests cover duplicates, shell/interpolation syntax,
quotes, escapes, NUL, CRLF, malformed and empty input; fuzz seed executed.
An initial test caught Scanner's CR stripping; a preserving split function fixed it.
No sustained fuzz campaign claimed.

`make verify-isolation`: exit 2, explicitly BLOCKED because the acceptance
harness is not yet implemented. Docker daemon probe returned 29.9.2; this is
availability evidence only. No containers or positive controls run yet.

CLI supports version only and rejects every other operation. Vault, staging,
guard and trusted-run implementation remain pending. No release binary claim.
