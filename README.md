# ANV — Access, Not Values

MIT-licensed, local-first experimental credential isolation for coding agents.
**Full-product release gate: BLOCKED. Native cross-platform and online-agent completion is mandatory; use synthetic data for development.**

Current work, tests, failures and review priorities are in
[CURRENT_STATUS.md](docs/control/CURRENT_STATUS.md) and the existing [draft PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).

The [online coding workflow](docs/ONLINE_CODING.md) now connects an ordinary owner
to the shared Linux worker for actual Codex work with separate limited auth and
explicit direct-IP policy. Local install/import/staging and integration tests pass;
authenticated developer acceptance is pending its gated native CI run. This does
not complete online PTY/recovery or the full platform/backend/agent contract.

The experimental [remote coding worker](docs/REMOTE_WORKER.md) now has explicit
administrator descriptions and owner-private profile creation. Endpoint and host
keys remain independently pinned; setup never discovers trust or grants VM,
backend, PTY or online-agent admission. Fresh native setup acceptance is pending.

The keyless [native application bundle commands](docs/NATIVE_APPLICATIONS.md)
prepare one owner-private binary for review and check its retained digest.
Native application execution, approval and credential delivery remain unsupported;
fresh six-native bundle acceptance is pending.

Use the [synthetic backend check](docs/BACKEND_CHECKS.md) to test the selected
reviewed workspace before supplying project inputs. The experimental Podman
check requires its explicit protected profile and private runtime state; new
native acceptance and broader backend/platform qualification remain separate.

ANV parses common literal dotenv into an encrypted owner-private vault.
The public `.anv` contains inert `NAME=anv://NAME` references. List and doctor
show names/status only. `anv work` runs an offline coding program against selected
text in disposable private memory, streams input/output and exports a reviewable
patch. A Linux Docker guard runs immutable images without host source mounts or
project env. Owner-signed plans authorize a separate secret-bearing trusted run.
Copy-only [migration](docs/design/MIGRATION.md) preserves encrypted byte-exact
originals. Explicit `migrate-many` combines2–16 inputs with duplicate names refused;
scoped six-native lifecycle/projection acceptance is recorded; exhaustive fault and current-source acceptance remain separate. `project-stage`/
`project-work` enforce a signed source projection that excludes every migrated
original, its known copies and private storage. Originals
remain untouched on the host; legacy `stage`/`work` retain explicit-selection
semantics without that migration policy.

For an interactive terminal, use `work-pty` or signed `project-work-pty` on the
admitted Linux Docker backend. Native AMD64/ARM64 sessions pass input, resize,
subprocess edit/test/patch and refusal/restoration tests. Exit normally to request
a patch; tested detach returns an error and withholds it. Read the
[PTY usage and scope](docs/USER_GUIDE.md#pty-workspace-sessions-linux-docker).

The manual `change-plan` / `export-changes` commands, and their signed `project-`
forms, support reviewed create/edit/delete patches from a separate owner copy.
Native rootful Linux `work-changes` also runs the coding program in a disposable
sandbox with the same reviewed candidate plan. A [synthetic demo](examples/changes/README.md)
covers nested and empty files. Read the [current evidence and remaining gates](docs/control/CURRENT_STATUS.md)
for each backend's verified scope.

An explicit [experimental finite Podman owner path](docs/FINITE_PODMAN_WORKFLOW.md)
now connects that edit/test/patch flow to the protected Podman profile. It gives
the guest empty stdin and returns captured output after normal cleanup. New CLI
acceptance is recorded with its source-specific scope; full cancellation,
VM/WSL2 and online-agent gates remain pending.

The separately selected [Podman owner terminal workflow](docs/PODMAN_TERMINAL_WORKFLOW.md)
supports the same reviewed coding loop on native rootful Linux. Known-terminal
rejected results can now complete exact cleanup without files/status/patch; live
terminal bytes already shown cannot be recalled. Twelve scoped signed/legacy
AMD64/ARM64 cleanup cases pass at the recorded source; current acceptance and
unsupported limits remain explicit in the linked evidence.

The [offline dependency example](examples/dependencies/README.md) installs a
reviewed local npm package inside the disposable coding workspace, uses it in a
subprocess and exports an edit/create/delete patch. Eight original native cases
pass at the recorded source. New [saved work plans](docs/WORK_PLANS.md) retain
reviewed public arguments behind a separate digest and re-enter existing checks.
Six native CLI and eight finite saved-plan cases pass at the recorded source;
`work-plan-check` now samples current public inputs before execution without
starting a sandbox or caching authority; its native refresh remains pending.
Online registry access and
separate agent authentication remain unfinished.

The untrusted agent must stay inside the guard. An agent with unrestricted shell
access to the owner's host can bypass this boundary. Owners must review the
entire trusted image and exact plan. No universal protection claim is made.

Independent automated review fixed baseline shutdown and durability issues.
The new workspace has real hosted acceptance; that earlier review does not cover
its new code. Current evidence and limits are in the [final report](docs/control/FINAL_REPORT.md).
No merge or publication is authorized. Start with [HANDOFF.md](HANDOFF.md) and the [mandatory completion contract](docs/COMPLETION.md).

## Try the synthetic demo

The language/API minimum is Go 1.26; candidate CI/builds use pinned Go 1.27.4.
A matching native toolchain and the system `patch` tool are required for tests.
The make commands below use a Unix shell; the native driver also supports Windows
with Git Bash at its documented fixed path.

```sh
make verify
GO=go bash scripts/demo.sh
```

For a synthetic coding loop, build/review the tool image and run the
[workspace demo](examples/workspace/README.md). Stage only reviewed files, run
the offline program, review/apply its patch manually, then restage and repeat.
No vault key is supplied to the coding program.

For actual Linux container tests, install Docker with builtin seccomp and
container freezing support:

```sh
make verify-isolation
```

The acceptance harness builds its own images with public tools and uses only
synthetic values. It creates a permissive positive control before asserting
restrictions. Docker and trusted run fail closed on unsupported configurations.

- [User guide](docs/USER_GUIDE.md)
- [Threat model](docs/design/THREAT_MODEL.md) and [owner boundary](docs/design/OWNER.md)
- [Acceptance matrix](docs/ACCEPTANCE.md)
- [Progress](PROGRESS.md), [plan](PLANS.md), [release gate](RELEASE_GATE.json)
- [Review and release instructions](docs/release/REVIEW.md)

Native candidate binaries and tests now run through six-target development CI;
only recorded native results count as platform evidence. Native macOS private
storage requires cgo/system SDK ACL APIs; an API-less cross-build fails closed.
macOS guard and named Codex/Claude online profiles remain unfinished mandatory
requirements. No public release or Homebrew package is published.
