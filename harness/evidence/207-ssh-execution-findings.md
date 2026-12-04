# SSH fixture execution-entry correction

## Known current failure and hypothesis

Parent independently validated source 059 run `47348296262` SSH failure artifact `15848776518` (1625 bytes, SHA256 `1dcd02e5d23ca577942a43100d6f9fc8c697f04cf4a38c0bc32339b98c69bdb5`). This agent did not download/read it, its raw output, provider authentication, model data or private logs. The supplied closed facts are callback 0, original ready-frame rejection, stderr present, shell-warning class, first-write prefix 70 bytes with SHA256 `be45b57d469b04c49846f3685f0afc3b11466f176af1149bc9785dd9a110e31f`. The message itself is unknown.

Source inspection finds the forced script, service home and authorized public key under `/run/anv-ssh-<16hex>`. Linux `execve(2)` documents EACCES for a noexec mount as well as denied prefix/interpreter/file permissions (`mkerrisk/man-pages`, `man2/execve.2`, blob `0d9582492ad1d0e82bb054ec70223ae4785ca105`). A noexec `/run` is therefore compatible with the supplied fixed-template length, but it is not established as the actual mount state or cause. No mount observation from an unrelated machine is used as evidence.

## Implemented exact route and preflight

Only the two assigned fixture/test files changed. The public entry now always uses a fresh protected `/var/lib/anv-ssh-<16hex>` sibling namespace alongside the existing protected worker-candidate filesystem. There is no conditional path fallback. All private 0700 directories, private host key/config/log paths, fixed worker command/sudoers, SSH authentication/forwarding/TTY/startup restrictions and stderr refusal remain unchanged.

Native tools, including setpriv/env/the fixed shell, require protected original and resolved root-controlled namespaces. After exclusive script/account creation and fresh service identity qualification, but before its sudoers grant or daemon startup, a mandatory point-in-time execution prerequisite checks:

- Original exact script bytes/native readback identity and captured worker-candidate bytes/identity/hash, same device, and ST_NOEXEC refusal. This is identity readback, not an unbroken held candidate descriptor; device equality alone is not an execution-mount proof.
- One fixed setpriv UID/GID drop, cleared supplementary groups and no-new-privileges, followed by env-i/chdir to the public home and the exact script pathname. The script is not read as an argument to `/bin/sh` or another interpreter. Its valid fixed shebang is exercised by normal pathname execution.
- SSH_ORIGINAL_COMMAND is absent. The source-order guard must reject 126 before sudo, with complete bounded EOF/join and exactly empty stdout/stderr. NNP is defense in depth, not proof of this source ordering. Script/candidate custody and public-directory protection are checked again afterward.

The existing bounded native runner supplies timeout 5, byte limit 4096 and exact-process teardown semantics. A refusal retains resources; there is no retry, interpreter bypass, stderr exception or private-parent chmod. Successful preflight proves only that this exact script can execute and reject an unset intent as the service identity. It grants no SSH, sudo, worker, model, result or cleanup authority. Original actual same-route pinned SSH capability and retirement remain mandatory.

## Verification and freeze

Four new inert controls passed in 0.012 seconds: fixed public namespace; exact UID/group/NNP/closed-env/probe argv and bounds; noexec/device/custody/root-identity/output/status refusal without retry; and original/resolved native-tool namespace admission. Python compilation and scoped diff checks passed. No account, daemon, service command, root operation, actual SSH/model execution or historical artifact replay was performed by this agent.

Frozen manifest `anv-ssh-varlib-entry-hashes.json`: helper `97fb1fd5a88678cb3a41c2ecd9ff9078d475cc8d5daa35f2e56080de7087bf6d`, tests `21134c64179673dd35ed2bef57f734cc7f48d41a2832d3989b9b22891f95c49c`. Captured results: `anv-ssh-varlib-entry-tests.log`. Independent final review found no confirmed scoped blocker and rechecked the exact two hashes. The copied four new groups and restricted daemon-rendering control passed in 0.008 seconds. Review `anv-ssh-varlib-entry-security-review.md`, SHA256 `fb281fa46d4f30061234dea97a1fe1d3b582287b43a9be404fa4fbaaf1ee3833`; review-hashes SHA256 `736db5cb528c3e2355e2ef3be57541926c7894b06104fdc7065c202be8dbb429`. It performed no old artifact, root, SSHD, provider or native execution and confirms neither the old warning cause nor new native success. Product installer, acceptance driver and workflow files are separate owners and were not edited. No commit/push was made here; native confirmation and the original failure's cause remain unresolved.
