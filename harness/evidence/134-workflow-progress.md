# 134 repeat AMD64 acceptance, preserved ARM64 failure, reusable artifact replay

Source `8a345f95f1e2770ec0f41ac97ee4bad6e90953bd`,
[push run46994781988](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46994781988).
AMD64 again completes all21 actual native reviewed-workspace cases. ARM64
completes four cases then refuses before signed-PTY probe execution: exit1,
empty stdout and no patch, with canonical transaction plus:

```text
ANV: guard refused: reviewed workspace initial daemon state
```

This is a different outer wrapper than the phase133 running-custody refusal.
It still discarded daemonCurrent's inner error. Neither run identifies the exact
daemon predicate or proves that both failures share a cause. The failed case's
later checks were not reached; its terminal-restoration observation alone does
not qualify cleanup or the remaining cases. ARM64 and the combined two-architecture
workflow remain unqualified. Both source-free mechanism/capability preludes pass.

## Original receipts

| Native | Artifact | Service ZIP SHA256 | Complete cases |
| --- | --- | --- | --- |
| AMD64 |15665967812|`3e4f3493c689a15cb9e3ad97ad5e7f6e644bb181399747611034220c8e93de3e`|21|
| ARM64 |15666967883|`e478587d2160771f99ef58272411e055ddc3024176449320138f4af6c4e5cce9`|4|

Original ZIPs134-{amd64-complete,arm64-incomplete}.zip and decoded
134-native-results.json retain both outcomes. ZIP digests/source/driver links
verify. The new checker also replays the complete AMD64 receipt and all eight
patch trees. That standalone check uses the report's binary digest as its input;
it is not a current packaged-byte comparison. No downloaded executable runs.

Six native core/build jobs and assembly, both legacy PTYs, ordinary Docker
isolation, Linux/macOS unit/source checks and both backend jobs pass at8a345f9.
Publication status is recorded separately in134-hosted-jobs.json; no running job
is represented as passed. Full-product completion correctly fails all80 pending.

## Diagnostic delta and local verification

Only four product lines change: capture() now preserves daemonCurrent's inner
closed guard error instead of discarding it. Captured-state short circuit remains
first, daemonCurrent is still called once otherwise, and success/failure handling,
predicates, deadlines, cleanup and retries remain unchanged. The independent
backend report is134-backend-capture-review.md (reviewer's original label135).
This improves the next observation; it does not fix or explain the refusal.

Focused local Go1.27.4 race command:

```sh
go test -race ./internal/guard ./cmd/anv -run '^TestReviewedWorkspace|^TestRealDocker' -count=1
```

PASS guard4.123s/CLI1.201s;134-local-focused.log. Non-root local tests do not
qualify privileged Docker behavior.

## Reused offline checker

`harness/verify_workspace_candidate.py` retains its original exact nine-role mode.
An optional integer `reviewed_run` now requires both additional
reviewed-workspace-{amd64,arm64} roles: eleven unique artifacts with pinned
run IDs/service digests/source. The helper reviewed_candidate.py verifies exact
21 ordered cases, actual root/native/Docker/source/tree/driver/image/raw/prelude
links and byte equality with the canonical packaged Linux binaries. It requires
all typed status/original/EOF/resource/terminal facts and exact mode diagnostics and complete marker/Go-result/footer lines,
with no failed/partial case or negative patch, including an empty negative patch.
Signed transaction/CID observations link to the producer's source-bound receipts;
raw journal records are not archived, so this is not independent journal replay.

All eight positive patches, including noop, are independently applied with
bounded system Git in fresh private trees. Fixed public paths and100644 metadata
are checked before application; inherited Git config, templates and hooks are
excluded. Final objects use lstat/regular-file checks and exact bytes, including
the pinned created_test.go raw string and empty files. Review found that substring marker/footer matches and a rewound writer counter
could survive repaired hashes; exact-line/status and monotonic-counter controls
now reject those forgeries. Initial accepted controls remain in the independent
[134 final review](134-security-artifact-final.md) and small content-hashed
134-review-controls.tar.gz bundle. Both findings are verified fixed within that
bounded scope. The inert .anv placeholder
is retained untouched; all-delete deliberately excludes .anv. No candidate/test
program is executed. This is receipt consistency/replay, not a new native run or
independent attestation of GitHub's host.

Seven control groups pass against the original successful9f AMD64 receipt, the
actual failed ARM64 receipt, and corruptions of role/source/digest/type/case/
transcript/refusal/patch/raw/TTY/writer relationships. All30 Python harness tests
pass. Optimized Python refuses before verification. Historical source332's full
nine-ZIP replay also passes with zero reviewed cases; report/log134-nine-backward.*
preserve backward compatibility without a new native claim.

```sh
python3 -m unittest discover -s harness -p 'test_*.py'
python3 harness/verify_workspace_candidate.py INDEX.json ZIP_DIRECTORY NEW_REPORT.json
```

Use the existing index format; for reviewed mode add `reviewed_run` and exactly
two artifact records named reviewed-workspace-amd64/arm64, each with id, name,
run_id and service digest. ZIP filenames remain github-actions-artifact-ID.zip.
Both qualified21-case reports and candidate-byte links are mandatory. A true
eleven-artifact qualification remains pending the actual ARM64 result; no
synthetic substitute is presented as native acceptance.

Next: obtain the preserved initial daemon error or complete all cases, address
only the evidenced cause, then run the complete source-matched eleven-artifact
proof. Continue common Podman/native/VM/WSL2/online/product work after this usable
flow checkpoint. Full80-cell completion remains mandatory; no merge/publication.
