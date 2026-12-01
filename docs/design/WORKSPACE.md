# Sandboxed offline coding workspace

`anv work SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...]` connects
standard input/output to a coding program in a disposable Linux container, then
exports selected edits as a reviewable patch. No owner key or vault is accepted.
Original source and snapshots stay outside the container and are never changed.

Only the reviewed snapshot's regular text files are copied as archive bytes to
a newly-created Docker-managed memory volume at /work. No repository, home, .git, secret directory,
or socket is mounted. The image must already exist under an immutable reviewed
ID, have only the canonical PATH default, and contain /bin/sleep and /bin/tar.
The volume is created with the local tmpfs driver and verified options/labels;
no disk-volume or user-path bind substitute is allowed. Docker archive APIs cannot
read container-private tmpfs mounts, so the managed memory volume permits frozen
export without relaxing root or freezing policy. All coding tools/dependencies must already be baked into it: network stays none.
The existing baseline guard and secret-bearing trusted run do not enable this
workspace profile or its writable memory filesystem.

Root stays read-only. The sole extra filesystem is a per-run 128 MiB Docker-managed memory-backed volume at
/work, UID/GID 65534, mode 0700, nosuid/nodev, executable for compiled tests.
Capabilities remain dropped, NNP/seccomp/private namespaces/resource limits stay
in force. HOME and TMPDIR are fixed private scratch paths, never inherited.
Input is extracted by a non-root container process; direct daemon archive writes
into read-only roots are not a fallback. No untrusted archive is extracted onto
the host. The program runs through Docker exec with explicit option termination.

A real pause/unpause preflight is required before source is accepted. After the
coding process exits, the entire container is frozen, including detached
children. Only the exact selected paths are read back. Output capture is bounded
per file and in aggregate; archive links, special types, unexpected entries and
path mismatches are refused. Bytes must pass the same text/public-reference
validation as manual export. Extra caches/scratch files are ignored. In-container
hardlinks may flatten to bytes; no links are recreated on the host.

Normal program failure (exit 1–124) can still produce a validated patch and is
reported as failure. Cancellation, transport/validation errors, unsupported
freeze or cleanup failure produce no patch. Ordinary CLI signals use the reviewed
cancellation mechanism. Uncatchable supervisor/host/daemon failures retain the
known orphan/recovery limitation; there is no independent daemon watchdog.
The default session limit is 30 minutes. Input is a stream, not a pseudo-TTY.

Hosted Linux run 46721407961 passes the real edit/test/patch, unsafe-output,
cancellation and shell/Go demo acceptance; see evidence 016. Local runtime
diagnostic: Docker 29.9.2 rootless reports freezer not
supported (cgroup.freeze missing). The workflow fails before editing on that
runtime. Supported-path proof comes from real Linux CI; no pause
bypass, host mount, privileged fallback or mocked isolation proof is allowed.

This increment is not a verified named Codex/Claude online integration or macOS
guard. The completed independent review applies to the recorded baseline; its
provenance is retained and is not presented as review of this new workspace code.

Owner-facing image recipe and stream-based shell/Go demo are under
examples/workspace and scripts/demo-workspace.sh. They contain only public tools
and synthetic source, do not auto-pull at runtime, and never auto-apply patches.

Memory volume names are cryptographically random, not CLI-selectable. Driver,
tmpfs device/options, no-copy mount and per-run labels are verified. Only that
label-matched volume is removed after its container. Host/daemon failure can
leave labelled containers/volumes for transaction-specific owner recovery.
List volumes with `docker --host=unix:///var/run/docker.sock volume ls --filter=label=org.anv.run`.
Match the exact `org.anv.run` transaction label and `anv-work-TRANSACTION` name to
the interrupted container/operation. Remove that exact container first (unpause
if necessary), then `docker --host=unix:///var/run/docker.sock volume rm EXACT_VOLUME`.
Do not force-remove or prune unrelated volumes or interrupt another active run.
