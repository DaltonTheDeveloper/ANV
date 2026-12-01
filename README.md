# ANV — Access, Not Values

MIT-licensed, local-first experimental credential isolation for coding agents.
**Release gate: READY_EXPERIMENTAL for the documented Linux/offline subset. Use synthetic data for evaluation.**

ANV imports a deliberately strict dotenv subset into an encrypted private vault.
The public `.anv` contains inert `NAME=anv://NAME` references. List and doctor
show names/status only. Reviewed text snapshots support patch export. A Linux
Docker guard runs immutable images offline without host mounts or project env.
Owner-signed plans authorize a separate secret-bearing trusted run.

The untrusted agent must stay inside the guard. An agent with unrestricted shell
access to the owner's host can bypass this boundary. Owners must review the
entire trusted image and exact plan. No universal protection claim is made.

Independent automated review fixed a Medium shutdown issue and a Low durability
issue; current evidence and residual limits are in the [final report](docs/control/FINAL_REPORT.md).
No merge or publication is authorized. Start with [HANDOFF.md](HANDOFF.md).

## Try the synthetic demo

The language/API minimum is Go 1.25; candidate CI/builds use pinned Go 1.27.4.
A Unix host and the system `patch` tool are required for tests.

```sh
make verify
GO=go bash scripts/demo.sh
```

For actual Linux container tests, install Docker with builtin seccomp support:

```sh
make verify-isolation
```

The acceptance harness builds its own scratch image and uses only synthetic
values. It creates a deliberately permissive positive control before asserting
restrictions. Docker and trusted run fail closed on unsupported configurations.

- [User guide](docs/USER_GUIDE.md)
- [Threat model](docs/design/THREAT_MODEL.md) and [owner boundary](docs/design/OWNER.md)
- [Acceptance matrix](docs/ACCEPTANCE.md)
- [Progress](PROGRESS.md), [plan](PLANS.md), [release gate](RELEASE_GATE.json)
- [Review and release instructions](docs/release/REVIEW.md)

Linux/macOS binaries can be cross-built locally; cross-compilation does not
verify runtime behavior. macOS guard and named Codex/Claude online profiles
remain unverified experiments. No public release or Homebrew package is published.
