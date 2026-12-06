# 126 complete experimental reviewed-workspace implementation

Base: `40c6d3f76ccf859999745ed816602f7bc684c831` plus the source hashes recorded
in126-final-source-hashes.json. Root implements; two separate read-only agents
review copied source/controls. No merge, release, tag or publication. Full goal
ACTIVE; release BLOCKED and all80 aggregate mandatory cells remain pending.

## Product behavior

The four `work-changes[-pty]`/`project-work-changes[-pty]` commands integrate
snapshot-bound public change plans, original native memory-volume custody,
candidate-only text reads, whole-cgroup freezing, exact cleanup, renewed owner
authority checks and exclusive patch output. Nested/empty creates and authorized
deletes are supported in the implementation. Binary changes remain unsupported.
The source-free synthetic `backend-check-changes` runs the same native path.

This is an experimental callable native Linux AMD64/ARM64 rootful Docker path,
requiring an explicitly root-run operator, fixed local socket/protected default
data root, original daemon/listener/init/cgroup/mount bindings and native kernel
facilities. Unsupported contexts refuse. CLI never elevates or repairs host
permissions. Host owner/daemon and the existing same-UID-host-process exclusion
remain trusted. Native observer checks supplement the protected Docker CLI path;
they do not authenticate the CLI's independently opened connections.

Original supervisor handles remain CLOEXEC and close before cleanup. They are
not serialized or reconstructed by recovery. Only raw native ENOENT beneath
verified parents establishes absence; TAR omission/HTTP404 never does. The tool
gets no project key/value, host source/home/vault/socket mount or supervisor FD.
No proxy, new network/auth authority, automatic host patch apply, VM/WSL2 or
Podman admission is added. Normal stream failure can export a validated patch;
PTY client/restore failure cannot. Guest PTY completion and executable modes stay
unverified, with the existing text100644 format convention disclosed.

## Actual local results

Go1.27.4, native Linux AMD64, EUID1000:

```sh
PATH=/workspace/scratch/toolchain/go/bin:$PATH make verify
python3 -m unittest discover -s harness -p 'test_*.py'
python3 -m py_compile harness/reviewed_workspace.py harness/reviewed_controls.py harness/native_core.py scripts/assemble-candidate.py
bash -n harness/reviewed_workspace.sh
git diff --check
```

PASS: Go race suite (guard45.176s; CLI1.355s), vet/build,23 Python tests, syntax
and diff checks.20 closed CLI cases exercise signed/legacy/PTY authority,
revalidation, create/edit/delete, cancellation, error/status/output and valid
unlock-key rejection. Native tests execute nonroot owner refusal, own-process
pidfd/close, closed standard-input refusal and paired child FD controls. **Root
UID65534 content positives and real rootful Docker are not run locally.**
Logs:126-local-verify.log,126-local-python.log,126-local-cli.log,
126-local-native-primitives.log,126-local-metadata.log and
126-local-harness-controls.log. Earlier focused logs have their own earlier
source scope; the final full verification and manifests distinguish current bytes.

## Findings and corrections preserved

-125 demonstrates that inherited listener creator credentials may name PID1,
  while original dockerd lifetime and its held listener FD require separate
  binding. PID file/engine ID alone are insufficient. It uses own unprivileged
  synthetic processes and pinned Moby28 source, not actual installed-root proof.
-126 initial reviews reproduce accepted Unix-row and spaced-path compatibility
  failures and shared-host mount parsing. Fixed parser retains exact listener
  pathname authority and namespace-local mount/propagation identity; guest work
  remains private. Retained original socket/pidfd and original namespace checks
  were tightened. No hostile-host-writer exclusion claim was added.
- The synthetic Go probe initially detected a Go1.27 runtime-owned cpu.max FD
  even without an intentionally inherited marker. A fixture-only Go debug
  directive and fixed one-CPU runtime remove that unrelated descriptor; rebuilt
  PATH-only controls now require no-extra40 versus passed-marker0. Product
  environment/resource policies and FD allowlist were not relaxed.
- Review reproduced false acceptance-test behavior: signed transaction stderr
  was mistaken for the final error; a dirty checkout was only recorded; a
  zero-test `PASS` could satisfy the root prelude; a60010-byte completed transcript
  truncated to32768 bytes. Corrections require exact first transaction prefix
  plus original journal binding, a clean checkout, exact executed root groups
  and positive marker, and full bounded EOF draining. PTY restoration is measured
  before closing the parent's slave, allowing honest master EOF afterward.
- Evidence publication initially traversed unknown files; the finite flat
  whitelist and held nofollow/single-link file checks correct this. Review then
  reproduced final fsync failure leaving success flags. The final guarded
  write/sync/close path latches false and best-effort rewrites only the original
  evidence inodes. Storage failure remains an explicitly failed/unpublishable
  run; no universally durable error tombstone is promised. Five Python groups
  cover actual pipe/PTY output, exact transaction, missing/skipped root tests,
  unknown/type/link publication and write/sync/close/persistent-sync faults.

Read125/126 initial and final reports/manifests. The content-addressed controls
bundle preserves original failures, source snapshots, independent controls and
corrected reruns. Signed-download tool metadata is hash-only and not published.
These are bounded automated reviews; no human certification or final-product
approval is claimed.

## Next actual qualification

The new `.github/workflows/reviewed-workspace.yml` builds the canonical native
candidate recipe on Ubuntu24.04 AMD64/ARM64, explicitly runs only synthetic
fixtures as root and preserves evidence even on failure.21 declared cases cover
legacy/signed stream and actual owner PTY, real Go edit/create/delete/test,
separate synthetic Git check/apply/exact trees, empty/all-deleted/noop results,
socket/FIFO/link/hardlink/parent/oversize/content/permission-plan refusals and
SIGTERM. Root primitive groups, same-probe host FD positive/negative, actual
same-CID moving/frozen/resumed writer, original bytes/identity/mode/mtime,
original termios and exact container/volume cleanup are required. Built fixture
images are not included in that resource-set claim. All native source/build,
legacy Docker/PTY, backend/publication and scanning regressions also need fresh
source-matched receipts after these common-path changes.

Runnable on a fresh supported native runner with Docker, Go1.27.4, Python3,
Git and noninteractive operator sudo:

```sh
ANV_REVIEWED_EVIDENCE_DIR=/absolute/new-evidence-directory bash harness/reviewed_workspace.sh
```

**No actual new hosted result is claimed in this commit.** A passing finite
21-case component run would still leave native identity/mount/replacement/error/
cleanup fault expansion, broader crashes/daemon failures, equivalent common
Podman/native/VM/WSL2 workflows, portable trusted-app injection, dependencies/
explicit network/limited real Codex/Claude/generic auth, packages, complete attack
matrices and final independent product review. The three prior Podman failures
remain123 with unresolved precise causes; unknown mutation outcomes are never
retried/adopted. Runner/account choices remain deferred by the owner until needed.
