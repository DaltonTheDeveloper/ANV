# Controlled rootful Podman service: local checkpoint

Follow-up: source dfab641 now passes actual native Linux amd64+arm64 service
provisioning, lifecycle and effective-control discovery in evidence045. Bounded
independent implementation review044 verified C11–C14 fixes;046 verifies ten
downloaded ZIPs and six-native development artifacts. The original local
checkpoint below remains historical; Podman Work/Trusted admission stays disabled.

Baseline8966d24. This increment provisions a dedicated Linux Podman4.9.3 service
only. Production Work/Trusted still select Docker. All80 full-product gates stay
pending; rootless/native-VM/WSL2/backend-recovery/online admission is unfinished.

Local Linux amd64 Go1.27.4 checks passed:

```sh
make verify
go test -race ./internal/guard -run '^TestPodmanService' -count=1
python3 -m unittest discover -s harness -p test_completion.py
python3 -m py_compile harness/podman_discovery.py harness/podman_service_lifecycle.py
git diff --check
```

These test canonical profile parsing, required metadata and wrong/unknown/null
readiness, independent root/runtime/arch expectations, controlled argv/env/cwd,
private create-only files, named-directory replacement, unsupported owners and
an unreaped-attempt seam retaining a durable restart block. They are synthetic
parser/filesystem/command-construction tests, not actual Podman/kernel proof.
All9completion-integrity tests pass, including optimized lifecycle-driver refusal.

Early design review043 is separate from implementation review. Its Pdeathsig,
single-Wait/thread, bounded IO/termination, explicit configurations and every-
preexisting-endpoint refusal constraints remain applicable. An early code review
identified a possible unreaped child after bounded shutdown; a durable fsynced
service.active marker now blocks another start even if the OS lease is released.
Only known Wait completion can remove the exact marker. Supervisor death, unknown
startup/termination and preexisting sockets never authorize adoption or deletion.

Actual native Linux amd64/arm64 product-service readiness, effective-control
discovery and normal/SIGKILL lifecycle/refusal checks are wired into CI but pending
at this checkpoint. Product code never sudo. Only the disposable hosted synthetic
administrator fixture elevates and removes its exact new temporary resources.
No project source, vault key, provider auth or original dotenv enters setup.
