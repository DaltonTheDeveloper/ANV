# 138 private finite Podman coding workflow and product cleanup

Later result: both new Work jobs failed their aggregate deadline; read [140](140-native-work-sharding.md). Statements below that jobs are running are historical snapshots, not current success.


Implemented on the existing branch/PR, after pulling. This is a source-level
increment whose new two-architecture Podman Work acceptance is still running. All22 ordinary CI jobs now pass; the [refreshed11-artifact component proof](138-artifact-proof.json) passes exact native/source/Docker-workflow relationships, using the unchanged existing verifier. This does not qualify the new private Podman Work path. [In-progress job receipts](138-hosted-in-progress.json) pin source8173621; native LinuxAMD64/ARM64 and macOSARM64, both unit jobs and contract integrity have passed at this capture. The new [Podman acceptance run](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47013684539) is still running; no current artifact proof or Podman result is inferred. It is not public Podman
CLI admission, PTY, active-cancellation cleanup or full-product completion.

The private normal workflow plans exact TAR/base64 chunks and the full journal
reserve before allocation, seeds only reviewed snapshot bytes, verifies those
bytes while frozen, executes the coding tool through existing authenticated
finite IO, freezes and reads only reviewed native candidates, and withholds all
files/output until successful product-owned teardown. The owner fixture uses
the existing Stage change plan and separately checks/applies its patch. No
key/vault/auth input, host source mount/socket or secret injection was added.

A distinct early Work purpose excludes historical forward-provider journals.
The original serialized owner must finish genuine terminal exec ACKs, disable
further actions and successfully close data custody before publishing its seal.
The narrowed capsule retains parent/process/cgroup/journal custody. It dispatches
each DELETE once after durable begin, requires real ACKs, strict API/native
reconciliation, fresh original-domain retirement before volume mutation and
completion, and checked native closure before done. Fresh-process recovery is
cleanup-only for a complete unspent seal, with fresh binding/identity/parent
checks and data closure. Any prior deletion boundary refuses recovery; no
lost reply, API absence or visible record restores Work or grants a retry.

A complete seal may survive a publication error only because all its semantic
facts precede its first byte. The failed original writer stops all provider
actions and results. A later cleanup loader still needs a complete valid,
unpoisoned prefix and fresh independent checks; absence of poison does not prove
the earlier append returned successfully. Existing trusted-host/no-rollback
assumptions remain. No new crash/fault matrix is claimed.

## Review findings and corrections

- Backend review requested distinct create/start/pause/unpause diagnostics and
  preserving the cleanup/recovery error. Fixed without reordering operations.
- Security review found stale retirement snapshots across volume removal/done.
  Added fresh binding-bracketed native retirement at both boundaries.
- Security review found missing named ancestry correspondence after final-name
  ENOENT. Held and freshly named root/graph/volumes are checked before and after.
- Root found failed native tests would remove their journal via t.TempDir.
  Work/recovery directories now survive a failed test and their paths are logged;
  successful synthetic fixtures remove only their own directories. The hosted
  VM remains ephemeral; this is not persistent fault-state archival proof.
- The first full race run failed the old function-body preservation hash after
  the new sealed-state refusal. The test now requires/removes exactly that one
  additional refusal before checking the unchanged baseline hash; a sealed-state
  negative was added. No arbitrary hash refresh or guard relaxation.

The review reports distinguish executed controls on their pinned initial copies
from statically inspected final deltas. They are automated independent reviews,
not human certification or actual daemon/native acceptance.

## Local verification and actual acceptance instructions

Go1.27.4: full `go test -race ./...` passed (guard53.762s) after the structural
test correction. Subsequent focused Work/live-publication/volume/retirement
race checks passed (guard7.035s); the final native fixture compiles and skips
without its dedicated environment (0.005s). `go vet ./...`, development CLI build,
Python syntax check, all31 Python harness tests and completion-contract validation
pass. `completion.py --require-complete` must still fail for80 pending cells.
Local UID1000 cannot qualify privileged native Podman behavior.

The new `podman-work.yml` runs Ubuntu24.04 AMD64 and ARM64 with the existing
dedicated rootful prerequisite. Reproduce only on a disposable native runner
with Go1.27.4 and the documented sudo fixture access:

```sh
sudo -n /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/python3 harness/prepare_podman_ci.py
python3 harness/podman_discovery.py amd64 podman-work-out --managed-service --work-flow
```

Use `arm64` on the actual native ARM64 runner. The driver requires clean pinned
Git source, preserves the normal backend prelude, builds its explicit test image,
then requires eight signed/legacy full/edit-test, acknowledged nonzero exit7,
all-selected deletion and noop rows, plus fresh-process unspent-seal recovery.
The source-free recovery control also checks the original data FD is closed,
the sealed owner cannot exec, and a completed prefix cannot be replayed. Exact
resource sets and originals' bytes/inode/mode/mtime must match; separate Git patch
trees must match exactly. The complete bounded Work transcript is hashed in the
report. Failed/unresolved Work retains the dedicated profile; fixture admin
cleanup cannot substitute for product teardown.

The existing mode name `stream-failure` means genuine terminal agent exit7;
it is not failed transport/cancellation proof. This fixture executes library
test code and a development owner/service CLI; canonical packaged-byte linkage
for this new internal path is not claimed. Existing137 candidate proof stays
historical until applicable native/workflow/artifact checks are refreshed.

## Required remaining work

Generic interactive IO/PTY/resize, joined active-cancellation termination/cleanup,
pending/crash/lost-reply/changed-identity negatives and public owner/CLI dispatch
remain mandatory. Ordinary errors currently withhold output and retain unresolved
resources; that is conservative refusal, not complete cancellation recovery.
VM/WSL2/native backend equivalence, portable trusted injection, dependencies and
network policy, separately limited real Codex/Claude/generic agents, packages,
source-matched reproduction and final review remain unfinished. All80 aggregate
full-product gates stay pending and RELEASE_GATE stays BLOCKED. No reliable full
ETA, merge or publication authorization follows.


## Next integration under construction

The uncommitted phase139 tree adds owned nonblocking terminal OFDs under the
reviewed serialized-actor design. Local real terminal input/output/cancellation,
original-OFD flags and exact restore controls pass3.220s. Its first fixture run
filled the master buffer then blocked Go's own final PASS output; the fixture
now waits for completed blocked-write/restore control before draining. This is
local terminal evidence only, not a Podman/PTY/product pass or new public route.
The next integrated task is real Tty IO/resize/terminal proof and cancellation.
Pinned source review excludes unsafe exec-stop/wait shortcuts; cleanup authority
still needs exact stopped state/retirement and outstanding daemon-handler limits.
