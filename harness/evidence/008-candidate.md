# Candidate evidence — 2026-12-01

Artifact source: 969897f013797327290020ad09f77b57c357a297.
Compiler: go1.27.4 linux/amd64; CGO disabled, trimpath, buildvcs false,
stripped symbols and empty build ID. Two clean builds into candidate-final-a
and candidate-final-b produced byte-identical files. Every SHA256SUMS entry
verified. Recorded hashes: 008-artifacts.sha256.

Targets: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64. Native linux/amd64
artifact passed synthetic import/list/doctor and canonical public .anv staging.
Other local targets were cross-built, not executed. No code signing or public
release was performed. Source archive and toolchain/source metadata are included.

Hosted verify run 46594603499 passed at the artifact source revision:
https://github.com/DaltonTheDeveloper/ANV/actions/runs/46594603499
The workflow includes Linux/macOS core, real Linux Docker isolation and a stored
candidate artifact. The earlier expanded workflow 46594128114 also passed all
four jobs. Its artifact ID was 15460208786; hosted artifacts use the workflow's
Go 1.25 compiler, so their hashes need not equal the local Go 1.27.4 build.

Latest local make verify passed. Latest local make verify-isolation passed the
baseline guard, selected-only trusted run, output suppression, replay/missing
approval/tampered plan/wrong manifest refusal and real cancellation cleanup.
It additionally compared actual PID, mount, network, UTS, IPC and cgroup namespace
IDs against an independently read host-process positive control; all differed.
These last namespace-fixture additions postdate artifact source and change no
CLI package code. Hosted confirmation is now recorded in 009-ci-confirmation.json.

Independent security review is not complete. Cross-built macOS guard and named
online profiles remain unverified. Power-loss and disconnected-daemon recovery
are limitations, not claimed fault-injection successes.
