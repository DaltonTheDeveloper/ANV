# Six-native manual changes and candidate-byte PTY milestone

Verified product source: `332e4010bcc5fc7702c6f8d3bfa873b2968d16b3`.
This is a scoped development component, not full-product release qualification.

## Implemented and actually exercised

The owner-copy change-plan/export commands and signed project forms pass on
actual Windows/macOS/Linux AMD64+ARM64. Each native suite runs uncached Go tests,
including real Git create/edit/delete/empty/all-deleted and link/type/error/key/
signature/cancellation controls. Individual link negatives and non-Windows socket
children must actually pass, not skip. Each compiled native candidate then runs
the migrated/signed command flow and separate-copy Git application. Originals
remain retained. Two clean native builds per target and assembly pass.

The original key-fixture failure at7deb5f0 is preserved121. Its repair uses
public private-directory initialization instead of generic TempDir permissions;
the successful six-native rerun does not rewrite the first failure as a pass.

Both actual native Linux Docker PTY suites pass all eight cases each: legacy and
signed edit/test/patch, input/resize/interrupt/subprocess, exact runtime-state use,
client detach/error/cancel/EOF, link/oversize refusal and original terminal/resource
restoration. Captured Linux PTY binary hashes now equal the canonical packaged
native candidates on each architecture. The old development-recipe mismatch118
is closed for this source. Guest exit status and successful portable detach
export remain unverified; observed nonzero detach still withholds the patch.

## Captured CI and current failures

| Workflow | Source/run | Result and limit |
| --- | --- | --- |
| Native and assembly | branch332 / [46950318731](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46950318731) | All six native jobs and assembly pass |
| Actual Docker PTY | branch332 / [46950318837](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46950318837) | Both architectures/16 cases pass; matching candidate bytes |
| Docker/unit/contract | branch332 / [46950318652](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46950318652) | Isolation, both unit jobs, contract and artifacts pass; full-product completion fails80 pending cells |
| Normal backend | branch332 / [46950318711](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46950318711) | AMD64 fails, ARM64 passes |
| Publication | branch332 / [46950318859](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46950318859) | All four scoped shards pass; not a full backend/fault matrix |
| Additional failed PR attempts | merge76e3f234, same tree as332 | ARM64 normal backend46949889083 and phase publication46949888920 fail before intended fault coverage |

Overall CI is not fully green. [Independent bounded diagnosis](123-backend-ci-failures.md)
preserves the three failed ZIPs/logs and exact original record/trace boundaries.
One stops at an unknown container-create outcome; two stop during preparation.
The precise causes remain unknown. None exhausts the180s fixture budget, which
does not exclude shorter transport deadlines. They differ from the older6de pause
prelude. Keep guard/timeout/unknown-create/no-retry/profile-retention rules intact;
add bounded closed diagnostics rather than guess a cause or count a failed prelude
as an intended-negative PASS. [Job snapshots](123-current-jobs.json) retain the
literal captured API statuses, including metadata lag where present.

PR run metadata reports branch head332, but checkout reports its synthetic merge
76e3f234. The new proof deliberately uses branch push artifacts with exact332
report/source commits. The initial inspection refused merge-source substitution;
it was not a bad ZIP digest. No temporary PR Git object is needed for replay.

## Offline proof and independent review

[The proof](123-native-manual-and-pty.json) and [download index](123-download-index.json)
bind nine ZIP IDs/digests: six native build/report bundles, their assembly and
two PTY bundles. No downloaded executable is run or extracted. Replay checks
ZIP membership/digests, exact source archives against committed Git blobs, build
pairs, source/runner/test/child markers, compiled command argument/digest/negative/
Git relationships, assembly/report/binary links and actual captured PTY predicates.
It verifies captured consistency, not independent attestation of a live GitHub host.

The reusable checker loads exact-source archive rules from332 and the existing
PTY function from evidence commit27950d8. That helper was committed after its
tested8d product source; an initial wrong helper lookup failed before validation
and is preserved. Historical proofs stay immutable, and broad backend proof is
not copied/rerun just to verify this narrower milestone.

Independent [checker review](123-artifact-review.md) reproduces and verifies fixes
for Medium token-anywhere manual CLI evidence and Low accepted failed-build
records. The same complete forged nine-role replay now refuses; all nine actual
artifacts pass. Role/source/native-child/socket/command/build/ZIP/type/path/size/
digest and optimized-Python controls also refuse as expected. A withdrawn build-
membership concern is recorded as withdrawn, not invented as a repaired bypass.
Final checker SHA256: `72b2acb96aa21e65124a0044b3568f48661bb4e6099cd9cb5386ba3b911f37c7`.

Download the nine indexed ZIPs as `github-actions-artifact-ID.zip`, then run:

```sh
python3 harness/verify_workspace_candidate.py harness/evidence/123-download-index.json ZIP_DIRECTORY NEW_REPORT.json
```

The clone needs332 and279 in its branch history. The output must not already
exist. Root replay and a fresh single-branch source332 clone without alternates
both pass offline. Only the new checker is copied into that fresh source clone;
no downloaded code or binary is executed. All18 existing Python test groups pass.
There is no new all-target independent cross-host build claim.

Captured reports, controls/source variants, failed logs/ZIPs, upstream design
sources, hash manifests and standalone metadata use one content-addressed archive:
[123-controls.json](123-controls.json). Read its inner MANIFEST.json without
extracting or running any file:

```sh
tar -xOzf harness/evidence/123-controls.tar.gz MANIFEST.json
```

## Next usable flow and mandatory remainder

Sandbox create/delete is still unimplemented and disabled. The next whole flow
uses [original retained native memory custody](../../docs/design/NATIVE_REVIEWED_WORKSPACE.md)
and bounded direct candidate reads, after [backend122](122-backend-native-options.md),
[threat-scope clarification](122-host-threat-scope-addendum.md) and
[security124](124-native-changes-early-security.md) early review. It avoids TAR
omission and HTTP ENOENT provenance ambiguity without a proxy/helper container
or agent socket. No runtime admission follows from a design review.

Preserve the existing trusted-host boundary, never inherited supervisor handles,
original process/mount/cgroup custody, effective whole freeze, unambiguous native
errors, close-before-cleanup and final signed authority/plan revalidation. Qualify
the complete stream/PTY create/edit/delete/test/review-patch workflow on both
actual Linux architectures, then continue equivalent native/VM/WSL2/Podman paths.

Portable trusted-app injection, dependency/network policy, separately limited real
Codex/Claude/generic sessions, packages/reproduction and final full attack/review
acceptance remain mandatory. Goal ACTIVE, release BLOCKED/all80 complete-scope
cells pending. No Linux subset completion, merge, tag or publication is authorized.
