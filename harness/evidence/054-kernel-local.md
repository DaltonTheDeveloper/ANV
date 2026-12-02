# Host-trusted kernel capability measurement: local checkpoint

Baseline c55adbe. The internal component reads authenticated known container/
volume metadata and host kernel state, not selected-image assertions. It accepts
no public CID/process command and does not enable Podman Work or recovery.

The observer/service must share PID/mount/user/cgroup namespace and native root,
and proc's self PID must match the observer. The known live process is pinned
with pidfd/birth and an open proc directory; trusted daemon PID/state is repeated
after measurement. The exact independently named/labelled tmpfs volume is
validated before a pinned host-volume root FD supplies current inode uid/gid/
mode, filesystem size and mount device. This is correlated with /work mountinfo;
mount defaults alone are not advertised as current inode proof. Existing full
pre-start/no-host-bind inspection remains mandatory for future source admission.

Host checks include nonroot UID/GID, no supplementary groups/capabilities, NNP,
seccomp, private namespaces, loopback-only interface, readonly root, bounded
memory workspace, cgroup-v2 memory/CPU/PID limits and actual frozen state. No
process environment/memory, container-root or volume contents are read.

Early independent review raised the PID namespace mapping and inode/mount-default
distinctions during design. Both were incorporated before this checkpoint.
Podman4.9.3 paused-state Running=false is handled explicitly, distinct from Docker.

Local Go1.27.4 commands passed:

```sh
PATH=/workspace/scratch/toolchain/go/bin:$PATH go test -count=1 -race ./internal/guard ./cmd/anv
PATH=/workspace/scratch/toolchain/go/bin:$PATH make verify
python3 -m unittest discover -s harness -p test_completion.py
python3 -m py_compile harness/podman_discovery.py
python3 harness/completion.py
git diff --check
```

Logs:054-kernel-local-verify.log and054-kernel-integrity.log. Native local tests
use only the test process's proc/pidfd/namespace state and temporary directories;
they do not establish rootful service/kernel acceptance. The real fixture will
check running/frozen/unfrozen/finalfrozen writer identity, a permissive container,
an actual separate observer mount namespace and actual tmpfs-root mode fault with
exact restoration. Those privileged results and bounded implementation review
are pending. All80 mandatory complete-scope cells remain pending; release BLOCKED.

Remediation checkpoint: bounded review053 verified C15 held process lifetime and
C16 explicit incidental mount/propagation schema fixes. First463b430 native tests
failed at volume metadata on both architectures (055-first logs), not a passing
kernel result. Podman4.9.3 creates its named0700 parent as UID/GID65534; the revised
check pins that exact native schema behind root-private ancestors and rechecks
named parent/data correspondence, without repair/chown. Additional cgroup mount
root/device/membership/domain/freeze checks and honest non-atomic/swap scope are
recorded. Current full local verify/integrity pass in054-kernel-remediated logs;
actual remediated native qualification remains pending.

Final checkpoint at2d69d6d: the actual native Linux amd64+arm64 managed kernel
controls, exact fixture cleanup and service lifecycle now pass twice in055.
Review053 verifies C15/C16 and native-schema/fixture fixes; earlier pending/failed
checkpoints above remain historical. Empty Groups or exactly the redundant
primary65534 is accepted; foreign/zero/mixed/duplicate/noncanonical entries refuse.
Final local make verify passes in054-kernel-final-verify.log; corrected direct
harness scripts pass9+1 tests in054-kernel-final-*-tests.log. An initial module-style
invocation failed an import and is retained separately, not counted as a pass.
Full required completion still returns1 with all80pending. Evidence056 records
ten verified ZIPs and a runnable byte-proof replay. No Podman Work/recovery,
non-Linux privileged kernel, VM/WSL2 or online admission is implied.
