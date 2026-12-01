# Linux guard acceptance — 2026-12-01

Runtime: Docker 29.9.2, security options builtin seccomp, rootless, cgroupns.
Compiler: verified official Go 1.27.4 linux/amd64.

Final `make verify GO=/workspace/scratch/toolchain/go/bin/go`: PASS.
Final `make verify-isolation GO=/workspace/scratch/toolchain/go/bin/go`: PASS.
Probe image ID: sha256:98892e419c908e3d1bf2d75c17bcb2d82eb26ea4181dd1bb418b88ed1b8f78af.

Real unguarded synthetic positive control passed UID 0, visible synthetic host
marker, supplied synthetic env, writable root, and TCP connectivity to a synthetic
server container. Guarded run passed non-root UID, marker absence, no inherited
synthetic env (also with deliberately invalid inherited DOCKER_HOST), root write
denial, zero effective capabilities, no-new-privileges, absent Docker sockets,
absent /root/.ssh and /workspace/.git, and denied TCP to the same server.
Daemon container configuration was inspected before execution. Extra image env,
declared VOLUME, and mutable image tag adversarial cases were refused.

Earlier attempts failed: internet positive control unavailable; Docker rejects
literal --pid=private/--uts=private (private defaults now checked by inspect);
non-root probe execution initially denied because build output mode was owner
only (harness now explicitly sets 0755). None were bypassed by weakening the
sandbox. CI workflow added but no hosted GitHub CI run claimed.

This is a first Linux guard matrix, not trusted-run or staging acceptance.
Independent review and the complete release matrix remain pending.
