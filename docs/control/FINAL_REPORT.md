# ANV v0.1 release-candidate report

Classification: **BLOCKED**. Independent security review/signoff is outstanding.
The implementation and reproducible artifacts are reviewable in follow-up draft PR #2:
https://github.com/DaltonTheDeveloper/ANV/pull/2
The owner merged baseline PR #1 at a45cd5d while development continued.
Later hardening is isolated in PR #2. No release, tag or external announcement
has been published.

## Implemented

Strict non-interpolating dotenv import preserves originals and creates an
AES-256-GCM owner-private vault. Public .anv references are inert; list/doctor
emit names/status only. Explicit reviewed text snapshots bind content hashes to
a retained manifest digest; export creates a patch for manual review/apply.

Linux Docker guard uses a local immutable image ID, fixed argv, no host mounts,
no inherited project env, non-root UID, no capabilities, read-only root,
no-new-privileges, private namespaces and offline network. Owner-signed canonical
plans bind image ID, argv, selected key names, manifest digest, offline policy,
expiry and nonce. The trusted run has no agent-writable source mount, suppresses
program output and consumes approvals once. The agent cannot retrieve values
through an ANV CLI command. The trusted daemon temporarily sees container env.

## Verification

Local make verify and make verify-isolation pass with Go 1.27.4. Tests use only
synthetic data and real rootless Linux containers with positive controls. Evidence
covers encrypted storage/tamper, safe patch application, real host-file/env/root
restrictions, network denial against a reachable synthetic server, kernel
namespace comparison, selected-only values, output suppression, signed-plan
negative cases, replay refusal and actual cancellation cleanup.

Hosted Actions run 46594603499 passed Linux/macOS core, real Linux isolation and
artifact creation at 969897f013797327290020ad09f77b57c357a297. The expanded namespace/cancellation/signed-plan matrix also passed hosted run
46595223532 at 67022db66014965fbfdd59ef109baeb88911f6b3. Later changes are
documentation only; application package paths matched that historical artifact source before the
signed-expiry correction documented in evidence/011-expiry-and-repro.md. See
harness/evidence/009-ci-confirmation.json.

Two clean local builds at that source revision produced byte-identical Linux
and macOS amd64/arm64 binaries, source archives and metadata. Checksums are
recorded in harness/evidence/008-artifacts.sha256. Local files are under
/workspace/ANV/dist/candidate-final-a. Native Linux candidate smoke tests passed;
other targets were cross-built, not run locally. CI compiler versions differ
from the local compiler, so compare only builds with matching metadata.

## Limits and remaining gate

The owner host, signing authority and Docker daemon are trusted and outside the
guarded agent. An unrestricted same-UID host agent defeats this model. The owner
must review the entire image and exact plan. Manifest labels associate reviewed
inputs; they are not automatic build-provenance proof. Suppression does not
eliminate timing/exit-status side channels. Host crashes or daemon disconnection
can require manual residual-container inspection. Rotation/recovery, binary patch
export and online network policies are unsupported and fail closed where invoked.

macOS guard, ARM native execution and named Codex/Claude online profiles remain
unverified. Homebrew is a placeholder template; announcement text is unpublished.
Do not use real credentials while this gate remains blocked.

An independent reviewer must follow harness/roles/REVIEW.md, reproduce the
supported matrix, record findings and approve or require remediation. No
independent signoff or exhaustive fault-injection evidence is fabricated. Goal
remains active for remaining review and verification work.

Known-vulnerability verification: local govulncheck v1.10.0 returned no known
vulnerabilities with Go 1.27.4 and the 2026-11-24 database snapshot. CI is now
pinned to that compiler and checks vulnerabilities in both core jobs; see
harness/evidence/010-vulnerability-check.md. New hosted results are pending.

A medium signed-expiry lifecycle finding is now fixed and validated by a real
before/after regression. Earlier artifacts predate that fix and must not be
represented as the final hardened candidate. Replacement builds/checksums and
new hosted verification are pending; see harness/evidence/011-expiry-and-repro.md.
