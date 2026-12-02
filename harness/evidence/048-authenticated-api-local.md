# Authenticated read-only Podman API: local checkpoint

Follow-up at b3b022a: actual native Linux amd64+arm64 request-bound API checks,
managed discovery/lifecycle and six-native/source/Docker regressions pass twice.
Bounded implementation review049 found no confirmed defect in the read-only
scope; actual proof050 and downloaded native artifact verification051 remain
separate. Host-kernel workspace admission is still unimplemented.

Baseline03a92ca. Early independent review047 identified the separate preflight
socket/CLI connection gap and required host-trusted PID-bound kernel/resource
checks before workspace admission. This first increment resolves the transport
design with a direct native Unix HTTP client; kernel workspace admission remains
unimplemented. Production Work/Trusted/recovery still select Docker.

`podman-service-check PRIVATE_PROFILE` accepts no key, source, project, image,
auth or arbitrary endpoint/API. It pins the controlled provision and active
attempt, requires an actually held exclusive supervisor lease, verifies the
private socket inode and SO_PEERCRED/PID/birth/executable/argv, and returns that
same authenticated connection to the HTTP transport. A separately opened CLI
connection is not used for these requests. No proxy, TCP, redirect or mutating
API path exists. Headers/body and request time are bounded; the exact current
authority is checked again after the read. Raw API info is distinguished from
the Podman CLI's locally added serviceIsRemote flag.

Local Go1.27.4 commands passed:

```sh
PATH=/workspace/scratch/toolchain/go/bin:$PATH go test -count=1 -race ./internal/guard ./cmd/anv
PATH=/workspace/scratch/toolchain/go/bin:$PATH make verify
python3 -m unittest discover -s harness -p test_completion.py
python3 -m py_compile harness/podman_discovery.py
python3 harness/completion.py
git diff --check
```

Logs: 048-api-local-verify.log and048-api-integrity.log. The actual unprivileged
private AF_UNIX/HTTP test authenticates the same socket used by one request;
rejected-peer and invalid-resource controls send no request. Redirect, changed
post-read authority, oversize/duplicate JSON/header/status/deadline controls
refuse. Native file locks prove a lease must actually exclude another lock;
process birth is read from the actual test process. These are component tests,
not privileged Podman/kernel or full-product proof.

The initial lease fixture used securefs-disallowed O_RDWR and failed before lock
creation. The fixture now uses the supported O_WRONLY create-only operation;
product securefs policy is unchanged. Actual managed Linux amd64+arm64 service
check/changed-expectation tests and bounded implementation review are pending.
All80 mandatory full-product cells remain pending; release stays BLOCKED.
