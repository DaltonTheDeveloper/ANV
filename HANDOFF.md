# ANV active handoff

Continue on `feat/anv-v0.1-verification` and existing draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2). Pull before editing. No merge, publication, force push or subset-as-finished claim is authorized.

Read [AGENTS.md](AGENTS.md), [current report](docs/control/FINAL_REPORT.md), [release gate](RELEASE_GATE.json), and the [unchanged 80-gate contract](harness/COMPLETION_CONTRACT.json). Goal active; full cross-platform release BLOCKED; all 80 aggregate gates remain pending.

## Current developer outcome

- Source `c46e122` passes all six native Linux/macOS/Windows AMD64/ARM64 component jobs and assembly, including original terminal input/resize/cancellation/restoration and ordinary-owner install/import preparation.
- Both Mac development Homebrew packages pass install, test, normal uninstall and untap with private-group/no-sudo/network/IPC/retention/cleanup predicates. This is development-package proof, not final product release proof.
- Latest real-mode attempt at `4f3906a`, [run 47342246717](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47342246717), passes policy, immutable Codex image, pinned SSH capability and guarded interactive tool controls. Credential staging receives an empty `ANV_TEST_OPENAI_API_KEY` binding. No provider/model request occurs.
- Latest credential-free UI run47345082311 at70dcf passes the official keyboard-disable setting and guest adapter; strict owner filtering still refuses unknown CSI. The full pinned startup batch now has reviewed handling for exact virtual scroll-mode and optional BiDi inspection queries. New-image whole-stream acceptance is pending; owner filtering/modes remain unchanged.

## Next implementation work

1. Finish source-based SDK compatibility through its actual credential-free guarded UI control. Do not guess a new escape sequence per run or relax the owner filter.
2. Deliver reusable trusted Linux worker setup and saved interactive owner intent using the existing protocol/guard. These are implementation work; VM no-share validation and native deployment acceptance remain separate.
3. Once Actions supplies the designated dedicated, spending-limited account, run one actual normal-owner install/import/Codex-edit/test/manual-patch/fresh-isolated-retest scenario. Never use internal or project credentials. Do not repeat empty-binding checks without a provisioning change.
4. Complete shared VM/WSL2 deployment, full cancellation/recovery, dependencies, Claude/generic and remaining backend/profile matrix, trusted-application injection/faults, final packages/reproducibility and final review. Do not relabel these as hardware-only prerequisites.

External prerequisites are the usable dedicated test-account binding and suitable actual native VM/WSL2 hardware/configuration. The owner deferred runner/account setup choices until needed; do not repeatedly ask the same question or infer absent runners from denied inventory.

## Working efficiently and safely

Use synthetic project data only. Preserve project-secret exclusion, separate intentionally agent-readable provider authentication, no host/source/home/vault/socket mounts, no inherited project environment, no proxy or host execution fallback. Unknown results refuse and retain state; ordinary success in a later run does not diagnose an earlier intermittent failure.

Reuse applicable evidence and components. Inspect each new failure once, make a targeted functional correction, and run affected checks. Do not replay unchanged historical archives or manufacture aggregate completion from unrelated component passes. Keep GitHub progress and user updates current. Independent implementation may run in parallel with separate owned files; root coordinates commits.

[Latest component evidence](harness/evidence/202-native-matrix-and-online-blockers.md) · [current review brief](docs/control/PROGRESS_AUDIT.md) · [online instructions](docs/ONLINE_CODING.md). Historical handoff text is preserved in [HANDOFF_HISTORY_THROUGH_202.md](HANDOFF_HISTORY_THROUGH_202.md); historical claims are not current qualification.
