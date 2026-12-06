# 133 first complete native reviewed-workspace result and ARM64 diagnosis

Source `9f8101eb89155b6db7085f67c88bd87d07155f82`,
[push run 46992573771](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46992573771).

Linux AMD64 completes all 21 actual native rootful Docker cases with component
qualification true. This includes legacy and signed create/edit/delete, real Go
tests, separately applied Git patches, PTYs, subprocess/live-writer controls,
empty/all-deleted/noop output, ordinary command failure, filesystem/content/plan
refusals, cancellation, original retention and exact resource/terminal checks.
The source-free native propagation/guest mount-EPERM/ingress/EXDEV/current/nil-map/
owned restoration controls and capability check also pass on both architectures.

ARM64 completes the first 11 project cases, then the symlink case refuses before
the probe executes. Its stdout is empty; exit status is 1; no symlink.patch exists.
After the synthetic transaction identifier, stderr contains only:

```text
ANV: guard refused: reviewed workspace running custody
```

The harness correctly rejects the missing confinement/mode markers. The exact
failed custody predicate is unknown because the wrapper discarded its inner
error. This is not a passing symlink negative, and its later original/resource
checks were not reached. The remaining cases are unexecuted. Do not infer a
timeout, transient failure, safe cleanup, or an isolation defect from that message.
The combined two-architecture qualification remains false.

## Preserved original receipts

| Native | Artifact | Original service ZIP SHA256 | Complete cases |
| --- | --- | --- | --- |
| AMD64 |15664732841|`ed3e63652180e433a78b4ad33f92636893bfdb38801287fe53c4ec554c922f77`|21|
| ARM64 |15666990088|`e9bbb530bd74d5e7d71e6150a870bf27c958731a904e9619a2c4ae76324f5883`|11|

Original ZIPs are 133-amd64-complete.zip and 133-arm64-incomplete.zip. Decoded
reports, metadata and verified digest links are 133-native-results.json.
Service ZIP digests, pinned source/driver, prelude log, raw mount receipts,
completed-row transcript/patch hashes and case order were checked. No downloaded
executable was run. The source-free observation's restoration receipt does not
qualify the failed ARM64 project case's restoration.

All six native core/build jobs and assembly, both legacy Docker PTYs, ordinary
Docker isolation, Linux/macOS unit/source checks, both backend jobs and all four
publication shards pass at this source. 133-hosted-jobs.json records their job
IDs and outcomes. The full-product completion job correctly fails. A fresh
complete downloaded candidate-byte proof has not been assembled.

## Narrow diagnostic change

The next source preserves the current() inner error at the running and frozen
custody wrappers, preserves daemonCurrent errors, and replaces ten bare current()
errors with fixed bounded phase labels. The quota suffix comes only from four
literal policy keys. Conditions, short-circuit call order, deadlines, success
paths, native ownership and cleanup remain unchanged. No check is relaxed and
no unknown operation is retried. The reviewed-workspace harness is unchanged.

Focused local command (Go 1.27.4, non-root Linux):

```sh
go test -race ./internal/guard ./cmd/anv -run '^TestReviewedWorkspace|^TestRealDocker' -count=1
```

PASS: guard 4.161s, CLI 1.344s; original log 133-local-focused.log. This local
command does not qualify privileged Docker behavior. Independent read-only
diagnostic review [133](133-backend-diagnostic-review.md), original review hash
manifest and replayable 133-review-controls.tar.gz accompany this phase. The
reviewer used its own phase label134; the original report bytes are preserved.

## Reproduce and next checkpoint

Use the unchanged .github/workflows/reviewed-workspace.yml on dedicated
ubuntu-24.04 and ubuntu-24.04-arm runners with Go 1.27.4 and protected default
rootful Docker. `bash harness/reviewed_workspace.sh` creates only synthetic
fixtures and requires its explicit root fixture steps; inspect that script first.
It uploads the report, source-free receipts, full transcripts and patches even
on failure. Keep every failed attempt unqualified. The next run must either
complete all cases or retain the newly exposed exact custody diagnostic before
any behavioral fix is selected.

Full release remains BLOCKED: all 80 mandatory platform/backend/agent cells
aggregate requirements beyond these component results. Common Podman Work and
recovery, native/VM/WSL2 equivalence, portable trusted application injection,
dependency/network policies, limited live Codex/Claude/generic-agent auth,
packages and final review remain required. No full-product date is supported.
No merge or publication is authorized.
