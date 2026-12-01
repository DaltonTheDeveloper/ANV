# Mandatory full-product completion

The current goal requires native Windows, macOS, Linux amd64/arm64 and WSL2 on
both architectures, Docker and Podman (including desktop-OS VM paths), actual
online Codex/Claude and generic CLI workflows. A passing Linux subset is useful
regression evidence and cannot satisfy completion. No paid Docker Desktop is
required; open-source engine/VM paths must receive equivalent actual testing.

`harness/COMPLETION_CONTRACT.json` is the mandatory matrix. Every required gate
must pass, with source-pinned actual native commands, exit codes and checked log
digests. Cross-builds, emulation, mocks and a different OS cannot stand in for a
native run. Evidence records authentication only as status and provider/version,
never credential contents. Use synthetic project secrets and dedicated limited
agent test authentication. New relevant code invalidates earlier affected proof.

```sh
python3 harness/completion.py                     # validates truthful progress
python3 harness/completion.py --require-complete  # refuses incomplete release
make verify
make verify-isolation
```

CI validates the contract on every change. Full completion is a separate required
gate and is expected to fail until every requirement has actual evidence. A
candidate build is not a release approval. Keep all historical evidence intact.

Known starting prerequisites: this executor is Linux amd64 with rootless Docker
without effective freezing and no installed Podman. Repository self-hosted runner
inventory returned HTTP 403 (`Resource not accessible by integration`) via
`gh api repos/DaltonTheDeveloper/ANV/actions/runners`. That denies inventory only;
it does not prove runners do not exist. Dedicated online test authentication is
not configured in the selected environment. Hosted native core jobs and usable
VM/self-hosted paths must be attempted and their real outcomes recorded.

Runnable native/VM acceptance drivers and exact backend/auth setup requirements
will accompany implementation. Until implemented and executed, corresponding
gates stay pending or blocked; no manual unsupported-as-complete exception exists.
