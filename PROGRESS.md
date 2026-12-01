# ANV implementation progress

Status: in development. This is not a completed release candidate and must not be used with real credentials yet.

## Implemented and committed

- MIT license, specification, threat model and release gates.
- Strict dotenv parser with adversarial tests.
- Create-only AES-256-GCM encrypted vault import; originals are preserved.
- Inert public references and names-only list/doctor commands.
- Linux offline Docker guard with no host mounts or inherited project environment.
- Real synthetic container tests with positive controls for host-file access, environment, writable root and network connectivity.
- Digest-bound reviewed text snapshots and safe patch export.
- CI workflow configuration; hosted CI results are not yet claimed.

## Current work

Signed owner approval and the first synthetic secret-bearing trusted execution now pass locally. Independent review and broader failure/recovery testing remain pending. They must bind the immutable image ID, fixed arguments, selected key names, manifest digest and offline policy. The owner authority must remain outside the guarded agent.

## Remaining release gates

- Complete trusted-run acceptance and adversarial matrix.
- Independent security review and remediation of critical/high findings.
- Independent signoff on reproducible Linux/macOS artifacts and their recorded checksums.
- Review of the implemented demo, user documentation, Homebrew template and unpublished launch draft.
- Final verification and release classification.

See PLANS.md, harness/evidence, harness/STATE.json and RELEASE_GATE.json. Named online agent profiles and macOS guard remain unverified experiments. No universal protection claim is made.

The owner merged the initial baseline PR #1. Continuing hardening and release
evidence are on feat/anv-v0.1-verification in draft PR #2.

Hosted Linux/macOS core and Linux isolation jobs pass. Four local target builds
are byte-reproducible; see docs/control/FINAL_REPORT.md for exact source/toolchain.
