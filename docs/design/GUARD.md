# Experimental Linux guard

`anv guard sha256:IMAGE_ID /absolute/program [fixed arguments...]` runs an
explicit local image ID. Review that entire image before use. There is no image
pull, shell wrapping, mount option, secret delivery, project environment or
network enable option. macOS guard fails closed.

The Docker client executable must be root-owned and not group/other writable at
/usr/bin/docker or /usr/local/bin/docker. ANV uses the fixed local Unix socket,
a fresh private empty client configuration and a fixed client PATH. Inherited
DOCKER_HOST, contexts, registry credentials, client proxies and project env are
not passed. The daemon must report builtin seccomp support.

Image defaults are refused except Docker's single canonical PATH; ANV supplies
that same fixed PATH explicitly. Declared volumes and OnBuild instructions are
refused. Entrypoint, working directory and user are overridden; healthchecks are
disabled. No host files, homes, repositories, metadata, secrets or sockets are
mounted. Root is read-only, UID/GID is 65534, all capabilities are dropped,
no-new-privileges is set, IPC is disabled, network is none, and cgroup namespaces
are private. Docker's private default PID and UTS modes are required by inspect.
Container configuration is inspected before start. Resource limits and a
five-minute CLI timeout apply. Created containers are removed after execution.

`make verify-isolation` builds a dependency-free synthetic scratch image locally
and uses a separate synthetic container server as a network positive control.
Every printed true means that assertion passed (including expected denials).
An initial internet-based positive control failed in this hosted environment and
was replaced with the deterministic local server. This does not claim internet
access or verified named online agent profiles.

This guard runs code baked into reviewed images only. The separate secret-free
[workspace](WORKSPACE.md) adds selected source copies, streamed input/output and
patch capture in private memory. Neither profile mounts owner source. Signed
trusted execution follows [owner approval](OWNER.md) and permits no mounts.
A compromised daemon/host is outside this boundary.

The CLI handles SIGINT, SIGTERM and SIGHUP by cancelling execution and waiting
for bounded cleanup. SIGKILL, abrupt process failure, a suspended supervisor,
host crash or daemon loss can leave containers behind. Timeouts are enforced by
the live owner-side ANV process; Docker has no independent expiry watchdog.
