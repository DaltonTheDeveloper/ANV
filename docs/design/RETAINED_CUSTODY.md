# Internal retained native custody

Source221bcde implements a closeable internal process/live-mount session and
separate parent-directory custody. Bounded review070 and actual rootful native
Linux amd64+arm64 controls pass twice in072. This supplies prerequisites for
common Work and V2 recovery; neither public integration is implemented.

holdKernel preserves the existing complete pre/post service, container, mount,
volume and native kernel checks, then retains the original pidfd/proc/cgroup,
live tmpfs and parent handles. A fresh running/frozen check must still pass and
agree with those held handles. Any observed failure closes the session permanently.
Close is idempotent, including the raw pidfd; the descriptor-reuse regression
requires actual reuse before testing a second close. Calls are serialized; no
concurrent close/check contract is claimed.

Each finite exec/export retains its own session. The synthetic native fixture
additionally retains one session across its whole command/freeze/export loop.
The future common Work loop must explicitly keep one original session through
admission and source/input/export, rather than treating per-operation checks as
whole-workflow custody. Checks are snapshots, not continuous attestation.

Parent custody holds profile/graph/volumes/named-parent directory handles with
device/inode/mode/UID/GID stamps. Fresh root-relative openat2 opens forbid symlinks,
magic links, escapes and mount crossings. Root-owned nonwritable ancestors and
the exact65534:65534 mode0700 named parent are required. This helper opens no
_data handle and reads no selected contents. It remains usable after unmount,
while the separate live tmpfs identity must retire. Capture before the first
strict live proof is unsupported. The non-Linux helper refuses.

Release live data/process handles before daemon teardown; keep independent parent
custody through validation of the stopped volume and exact removal. These handles
cannot be serialized or restored after supervisor death. Their stamps are not a
finished persistent record format, deletion authority, cross-host backup identity
or proof against a trusted owner's unrestricted root process.

The fixture requires11checks,14terminal commands, five same-process snapshots,
parent-mode/permanent-session refusal, unchanged parent identity across actual
unmount, changed data identity, unmounted-live-policy refusal and removed-parent
refusal. It preserves edit/test/subprocess/alias/manual-patch/original-retention
and exact cleanup tests. Product code performs no metadata repair; only the
synthetic administrator fixture changes and restores its generated parent mode.

First-mount custody and persistent journal service/native epoch, event custody,
intent/start/candidate/ACK/poison ordering remain required. Existing container-only
teardown still refuses an already-absent CID and is not V2 deletion reconciliation.
Read [the V2 prerequisites](PODMAN_V2_JOURNAL.md) before integration. VM/WSL2,
PTY/online/auth and all remaining full-product gates retain their own requirements.
