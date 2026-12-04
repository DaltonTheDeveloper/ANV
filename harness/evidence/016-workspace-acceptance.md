# Real offline workspace acceptance — 2026-12-01

Application/test source: `44f6f90d4fcf62ec2cc899444c432011e1394550`.
[Hosted run 46721407961](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46721407961)
completed successfully. Isolation job: 142907517979. All inputs/prompts/authorities
and credentials were synthetic. These are implementation-author checks and real
CI results, not a new independent review or live language model demonstration.

## Commands and outcomes

- Local `make verify GO=/workspace/scratch/toolchain/go/bin/go`: PASS, Go 1.27.4
  Linux amd64 race tests, vet, build. Includes strict archive path/type/link/
  extra-entry/oversize/trailing-data checks, bounded Docker stdout capture and
  immutable snapshot/exact edit-set tests. Existing patch interoperability passes.
- Hosted Linux/macOS `make verify` and
  `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...`: PASS.
- Hosted `ANV_REVIEW_BASELINE_REF=f4542198e886093b43ce01d9cf1a335d07621648 make verify-isolation`:
  PASS, including the original real guard/trusted-run matrix and new workspace.
  CI fetches the original executable source for the signal before/after control.
- `harness/workspace.sh` builds a synthetic scratch image from the public probe,
  public OS tools and Go distribution. It never copies owner repo/home/config
  into the image. It starts its own reachable network positive-control server.
- The original selected Go test fails with `wrong greeting`, exits nonzero and
  saves an empty patch. Streamed `change greeting` input then edits the selected
  source, runs the actual Go test successfully and exports a patch. The system
  `patch -f -F 0 -p1` applies it to a separate copy. Original source and .env stay
  intact. Selected .anv remains canonical, and the private synthetic vault stays
  outside the container.
- The in-container probe checks real tmpfs type/size, UID 65534, NNP/zero effective
  capabilities, read-only root, no inherited host/project env or API_KEY, absent
  source .env/.git and host vault/socket paths, and denied network to the same
  reachable control server. Daemon configuration and exact memory-volume
  driver/options/label/mount identity are inspected before execution.
- Replacing a selected file with a symlink or 2 MiB output fails without a patch.
  `workspace_signals.py` observes the actual CLI running, sends SIGTERM, then
  requires a failure result, no patch and no remaining labelled container.
  The harness compares labelled volumes before/after; none from its runs remain.
- `GO=go bash scripts/demo-workspace.sh IMAGE_ID` runs a separate streamed
  shell/sed/Go editing example through the CLI: PASS. It exports a patch and
  retains original source. This uses actual public tools, not a simulated model.

Observed isolation-log markers:

```text
agent edited and tested reviewed source
patch exported for review (agent exit status 0)
workspace-edit-test-patch-original-retention=true
ANV: guard refused: workspace output validation
workspace-rejected-work-link=true
ANV: guard refused: workspace output copy
workspace-rejected-work-oversize=true
workspace-cli-signal-cleanup-no-patch=true
workspace-private-memory-volume-cleanup=true
workspace-streamed-shell-demo=true
```

The original matrix also passed selected-only trusted values/output suppression,
replay/tamper/manifest refusal, actual kernel namespace comparisons, cancellation,
signed expiry and CLI SIGINT/SIGTERM/SIGHUP cleanup. Its original executable
control still reproduces the old synthetic selected-secret container surviving
expiry. Neither independent-review fix was removed or weakened.

## Actual failures and resolution

Local Docker 29.9.2 rootless can execute the baseline matrix but cannot freeze a
container: `cgroup.freeze` is absent. New workspace refuses before source intake
there. That is not a local workspace PASS. No freeze bypass was introduced.

Initial hosted run 46718674870 passed core/baseline checks but failed new workspace
archive capture after reaching the real Go test. Docker's archive API cannot
retrieve container-private tmpfs contents. Current transport uses a new random
labelled local-driver tmpfs volume instead. Exact memory options and mount
identity are verified, root stays read-only, the container stays frozen during
capture, and no owner-path bind or disk-volume fallback is accepted. The real
filesystem-type/size probe and revised hosted acceptance pass. See development
record 015 for the unsuccessful approaches; they are not counted as proof.

## Artifact checks and limits

Two clean local `scripts/build-release.sh` runs at the recorded source produced
identical binaries, source archive and metadata. Downloaded CI ZIP and internal
checksums verify; all four CI binaries match local binaries. Source comparison
against the CI PR merge commit shows application/test/harness/build paths match.
Pinned govulncheck v1.10.0 finds no known vulnerability in any of the four binaries.
Native Linux amd64 artifact smoke passes version/help, synthetic import/retention,
inert refs, list/doctor, ciphertext/wrong-key/overwrite, owner authority,
stage/export and refusal checks. See provenance/checksums 017 for exact hashes.

Current non-Linux-amd64 candidate binaries were cross-built, not natively run.
Hosted macOS core tests do not verify macOS guard. Named online agents, a live
model, pseudo-TTY/job control, general added/deleted/binary patches, large-model
budgets and abnormal host/daemon recovery are not verified. Ordinary signals
permit cleanup; SIGKILL/crash/disconnect can still orphan labelled transactions.
Earlier review 013–014 covers its baseline, not new workspace code.
