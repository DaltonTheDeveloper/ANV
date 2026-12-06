# ANV controlled Podman service: early design review

2026-12-02. Baseline `8966d24678fd59077125fd6b67382ae0d04b1078`.
Design-only review of the supplied rootful Linux Podman 4.9.3 provisioning proposal,
existing BACKENDS.md/evidence030 requirements, discovery configuration and Go's
local Linux Pdeathsig documentation. Implementation is starting; no implementation
correctness or runtime certification is implied. No product edits, commits,
pushes, network or daemon execution by this reviewer.

## Assessment

The bounded design is appropriate: distinct private provisioning, no adoption of
an existing socket, exact controlled argv/environment, exclusive service lease,
no product sudo, no storage deletion, and no Work/Trusted/selector admission.
The following are concrete design constraints/failure cases to address before
calling the primitive implemented. They are not findings of unimplemented code.
Existing design030 requirements remain mandatory for subsequent backend admission.

### S1 — Parent-death SIGTERM is a delivery mechanism, not a stop guarantee

Go's SysProcAttr.Pdeathsig documentation explicitly says the creating THREAD's
termination triggers the signal. LockOSThread must precede Start, and the creator
goroutine/thread must stay alive until the child is completely reaped. Waiting
in another goroutine is possible, but the creator cannot return/unlock early.
Have exactly one Wait owner and hold the profile lease through its completion.

Use an explicit termination sequence; ordinary CommandContext default killing
must not silently race the intended TERM/deadline/KILL/reap policy. A cancelled
startup still has to reconcile a child accepted by Start. Child exit/readiness,
context cancellation and normal shutdown must converge on the same Wait result.
Bound pipe draining too: inherited stdout/stderr handles can keep Wait blocked.

SIGTERM may be handled, delayed or ignored. Pdeathsig targets the direct child,
not the whole process group, conmon, already-created containers or all descendants.
Setpgid provides a separate group but does not itself terminate that group.
After supervisor SIGKILL there is no living parent watchdog to escalate/reap.
Document that residual; do not claim guaranteed parent-death service termination
or container cleanup. If a stronger guarantee is required later, use a separately
controlled mechanism and actually test it.

Normal cancellation must signal only the known child/process group covered by
this primitive's explicit ownership policy, never an arbitrary PID from an old
file or a system-wide Podman/conmon match. A process group can outlive its leader;
reaping the leader alone is not proof that all descendants stopped. A foreground
service that unexpectedly daemonizes must fail readiness, not be adopted.

### S2 — An unlocked lease or failed connect does not establish a stale socket

A lease released by supervisor death says nothing by itself about whether its
service is still terminating or ignoring SIGTERM. Socket ownership and an
unresponsive connect are also insufficient proof of service death; a hung live
server can look unavailable. A saved PID without start/boot identity is vulnerable
to ordinary PID reuse.

Refusing every preexisting socket/object is the safest initial scope, including
symlinks, wrong types, apparently dead endpoints and inaccessible paths. Do not
unlink it merely to make startup succeed. Explicitly document blocked restart
and exact owner reconciliation if stale cleanup is deferred.

A future automatic cleanup needs the exact recorded socket native identity,
expected restrictive ownership, independently established server-process death
and no live endpoint, with native identity rechecks immediately before unlink.
Normal shutdown can remove only its own still-matching socket after the relevant
child is reaped; never recursively remove profile/graph/run storage. Do not treat
an idle deadline, a connection error or service lease acquisition as proof of
absence. Persistent provision generation and per-service instance/lifetime are
different identities; readiness info does not independently echo/authenticate an
owner-generated generation unless the protocol explicitly establishes that link.

### S3 — Control actual server configuration and helper resolution

Use a fixed private cwd in addition to a fully constructed environment. Explicitly
control storage.conf as well as containers/registries/auth/empty mounts/hooks.
Verify Podman 4.9.3's actual handling of system defaults, drop-ins, override files,
registry search snippets, implicit HOME/XDG configuration and helper paths; do
not assume one environment variable disables every search location. Ambient
credential/proxy/SSH/config discovery must never be consulted implicitly.

Pin the root-owned Podman/OCI runtime path, bytes and native identity under trusted
parent directories. Hashing then reopening a pathname is not atomic executable
pinning; document the trusted-root namespace assumption and fail on detected
replacement/update. Prefer strict refusal/review after package changes to silently
rewriting the provision. Record/check approved helper/runtime selection rather
than allowing caller PATH or project config to choose conmon/network/hooks tools.

Canonical configuration generation must correctly escape legal profile paths;
reject paths not representable safely, NUL/newline ambiguities and Linux Unix
socket paths exceeding the pathname limit before partial setup where practical.
Use exact argv boundaries, no shell wrapping and no arbitrary extra service flags.
A strict version check is a compatibility assertion, not a kernel-isolation test.

### S4 — Provisioning is create-only authority, not a repair/adoption operation

A versioned canonical manifest should bind the random generation, Linux/native
architecture, exact root/lease/role-directory identities, fixed executable hashes
and identities, and exact configuration bytes. Publish completion only after
private readback and durability checks. Incomplete creation remains incomplete;
re-running init must not overwrite or adopt it. Require real/effective owner
identity consistent with private-file validation; no automatic privilege change.

Keep immutable empty hooks/config roles separate from mutable graph/run data.
Validate that required-empty roles remain empty at each startup. Determine actual
legitimate HOME/XDG writes from native tests; if a role is expected to remain
empty, do not silently allow new auth/config files on restart. Role directories
cannot be symlink substitutions, copied identities or broad writable paths.
Persistent graph contents are engine state and must not be recursively repaired,
reinitialized or deleted just because validation/startup fails.

No project/source/argv/auth data belongs in the provision or diagnostic records.
Service output/readiness capture must be bounded and must not be passed wholesale
to an agent. Root-only filesystem control assumes a trusted root owner/host; it
cannot make an unrestricted root agent safe. This primitive does not grant an
agent access to the powerful service socket or provisioning directory.

### S5 — Readiness must match independent provision inputs and the live child

Check that the foreground child is still alive before and after readiness and
that the observed socket is the newly created owned endpoint, not a replaced or
unrelated responder. When usable, native Unix peer credentials/process identity
are additional evidence; UID 0 alone cannot identify this particular root service.

Bound and strictly parse version/info. Required values should be independently
pinned: server 4.9.3, Linux/native architecture, rootful mode, graph/run roots,
vfs driver, cgroupfs manager and exact approved OCI runtime. Compare directory
identities as well as canonical paths where available. Do not derive expected
roots/runtime/identity from the same info response being checked. Missing,
malformed, duplicate-key, wrong-type, oversized or conflicting data refuses.

Service readiness does not prove seccomp/resources/freezer/namespace/effective
work-volume confinement. Those later native kernel/capability checks, immutable
client+service binding and separate Podman journal are mandatory before any Work
admission. Docker V1 approval remains Docker-only.

## Required implementation acceptance scenarios

Use only a disposable native rootful Linux fixture and synthetic surrogate
children/data. No real credentials, owner projects or external targets are needed.

- Init success and readback; existing/partial root refusal; empty/long/quoted path
  handling; private permissions; config/role/binary tamper/replacement refusal.
- Second-supervisor exclusion; lease replacement/copied-profile refusal; child
  start failure, early exit and readiness timeout; cancellation at each startup
  boundary; TERM-responsive and TERM-ignoring surrogate; bounded kill/reap;
  creator-thread lifetime and actual supervisor-death delivery observations.
- Preexisting regular file/link/socket, live foreign endpoint and unresponsive
  endpoint all refuse without deletion. Normal stop retains graph/provision;
  stale-path restart is either proven safe or explicitly refused.
- Independently recorded expected roots/runtime/arch/generation are checked;
  wrong/missing/duplicate/malformed/oversized readiness data refuses. Ambient
  HOME/proxy/auth/config and cwd canaries do not affect effective configuration.
- Actual Podman 4.9.3 start/version/info/stop on both native Linux architectures;
  lease held until child reaped; preserved storage across only the supported
  restart path. Verify and report remaining helpers/containers separately from
  API service exit. Rootful results do not attest rootless or desktop VMs.

## Scope and remaining work

No new tests were run by this design-only review. Local source inspection included
Go 1.27.4 syscall/exec_linux.go, which describes creating-thread Pdeathsig semantics
and the parent-already-dead check. Implementation and its final file hashes will
receive a separately requested review. This provisioning increment cannot close
Work/Trusted/backend-selector, native VM/WSL2/online or full 80-gate product gates; the
existing broader completion contract is unchanged.
