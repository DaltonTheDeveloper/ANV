# Internal finite exec and frozen archive

Bounded implementation review065 found no confirmed defect at source ce230b8;
actual native Linux amd64+arm64 and Docker regressions pass twice in067. It adds no
public command, Work/Trusted selector, project/auth intake or recovery authority.
The full cross-platform completion contract remains mandatory. Docker keeps its
existing runtime client and V1 journal. No project secret, host source/home/vault,
socket or key is mounted or admitted into the synthetic service fixture.

Each command has fixed UID/GID65534, /work cwd, no privileged mode or TTY and an
explicit empty environment overlay. The fixed container environment is checked by
the native fixture. Arguments and request bytes are bounded. Input is an owned
finite byte slice, at most16MiB; any ctrl-P byte refuses because the pinned engine
uses an explicit ctrl-P/ctrl-Q detach sequence. Empty input disables AttachStdin.
No arbitrary reader or caller-owned descriptor is borrowed. Interactive PTY,
incremental display, job control and arbitrary binary stdin remain separate work.

The exact exec-create receipt and pre-start inspect bind the exec to its container
and ordered argv. Start uses one fresh peer-authenticated Unix connection, a
bounded HTTP upgrade and the same buffered reader for the first multiplexed frame.
The pinned4.9.3 source swaps Content-Type/Upgrade values; only the explicitly
qualified schema is accepted. There is no retry, proxy, CLI fallback or TCP
transport. Native acceptance must verify the actual installed server's schema.

Non-TTY output permits channels1/2 with strict reserved bytes, frame/count bounds
and a16MiB combined capture limit. Cancellation closes only the owned connection
and joins the finite input pump. Stream EOF and stderr text never establish
success: final inspect must show the same exec/container/process configuration,
Running=false, CanRemove=true and PID0. Codes0–124 are verified agent results;
125–255 refuse as outside the reviewed range. Before/after ownership and kernel
checks retain the same container PID/birth/cgroup. Unknown start/create/stream
outcomes block replacement commands and selected-file export. The exact known
container may still be removed; persistent V2 reconciliation is unfinished.

Export requires the exact container frozen and all existing kernel checks passing.
A trusted native root handle pins the approved tmpfs. O_PATH/openat2 uses BENEATH,
NO_SYMLINKS, NO_MAGICLINKS and NO_XDEV; only a bounded regular file with one link,
UID/GID65534 and no special mode is allowed. The host reads metadata only. File
contents come from the bounded authenticated archive endpoint. Held and reopened
file metadata, volume identity, process lifetime and frozen state are rechecked.

The shared archive parser validates physical framing before archive/tar normalizes
it: one USTAR regular member, at most one bounded local PAX header with unique
allowed path/time records, zero padding and at least two complete zero footer
blocks. Logical checksum/name/type/size checks remain independent. Nothing is
extracted on the host. Unknown extensions, xattrs, sparse files and incomplete
transfers fail closed. Actual Docker compatibility must be rerun after this
shared parser change. This framing check alone does not prove path provenance for
the older Docker export path.

The synthetic actual backend driver is the existing managed service fixture:

```sh
python3 harness/podman_discovery.py amd64 /tmp/anv-finite-exec-report --managed-service
```

Use a new output path on a disposable actual native Ubuntu24.04 host, architecture
matching the argument. Prerequisites and explicit administrator-only preparation
are in [PODMAN_SERVICE.md](PODMAN_SERVICE.md). Supply no credentials. The fixture
requires14 terminal-verified commands, before/after tests, a real shell subprocess,
actual alias refusals, frozen exported bytes and manual application of the patch
to a separate synthetic directory while retaining the original and snapshot.
Unknown outcomes retain the fixture and fail qualification; never delete markers
or retry blindly. Native Windows/macOS/WSL2 backend paths remain required work.
