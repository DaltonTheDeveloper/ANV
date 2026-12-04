# ANV progress — start here

**Goal active. Full cross-platform v0.1 release BLOCKED; all 80 aggregate gates pending.** Keep `feat/anv-v0.1-verification` and draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2). No merge or publication authorized.

[Current product report](docs/control/FINAL_REPORT.md) · [short review brief](docs/control/PROGRESS_AUDIT.md) · [handoff](HANDOFF.md) · [release gate](RELEASE_GATE.json).

Six native component workflows and both Mac development Homebrew workflows pass at their recorded source. Latest real-mode attempt at `4f3906a` passes actual policy, Codex image, SSH capability and guarded-tool controls, then receives an empty `ANV_TEST_OPENAI_API_KEY` binding. No model request or completed online coding application exists.

Actual Codex UI startup, whole-stream filtering, Ctrl-C exit, terminal restoration and guard cleanup pass at059818e in network-none/empty-auth mode. Its separate SSH fixture still refuses before auth, so the overall run fails. Saved interactive intent and reusable Linux worker installer/ordinary-owner check/isolated CI are implemented and reviewed; actual native installation acceptance is next.

Full VM/WSL2, recovery, dependencies, remaining agents/backends/profiles, final packages/reproducibility/attack matrix/review remain required. [Current implementation and exact results](harness/evidence/206-usable-worker-installation.md) · [historical progress](PROGRESS_HISTORY_THROUGH_202.md).
