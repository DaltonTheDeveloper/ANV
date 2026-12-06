# Staged Podman4.9.3 metadata validation

This increment does not enable a production Podman selector, native VM transport
or recovery journal. Full product remains BLOCKED with all80 gates pending.

The separate pre-start parser validates required field spelling/presence/type,
container/image/transaction/runtime identity, resources, namespaces, environment,
capabilities/security options and exact named memory-volume metadata. Docker's
schema and trusted Docker V1 approvals are unchanged. Duplicate JSON keys,
trailing input, excessive nesting, wrong identities, host binds, extra devices
and absent/unsafe policy fields refuse. Metadata cannot attest kernel enforcement
or server configuration; live discovery still requires its effective checks.

Actual historical amd64/arm64 observations031 pass the parser; these are parser
regression fixtures, not fresh runtime proof. Live discovery now saves its own
responses and independently recorded create IDs/token/image/runtime/configured
storage path, then runs TestPodmanDiscoveryProfile against them before passing.
Actual hosted acceptance and independent review are pending at this checkpoint.

Local Linux amd64 Go1.27.4 commands passed:

```sh
go test -race ./internal/guard -run '^TestPodman' -count=1
make verify
python3 -m py_compile harness/podman_discovery.py
python3 -m unittest discover -s harness -p test_completion.py
git diff --check
```

The seven completion-integrity tests include a real Git-tree check that changing
only Podman discovery invalidates old source proof. The freshness list now
includes backendprobe and podman_discovery.py. No mandatory gate was removed,
waived or marked pass. Review and live-CI results will be recorded separately.

## Follow-up

Independent review035 verified fixes for C7 Low (cold compilation inside the idle
service window) and C8 Low (live wrapper allowed historical identity fallback).
Final-source d0a3d97 actual Podman discovery passes both architectures, including
metadata parser and cleanup; six native jobs/candidate assembly pass twice, and
Docker/source/contract regressions pass with expected full-product refusal.
See evidence036 for pinned runs, log digests and honest remaining scope.
