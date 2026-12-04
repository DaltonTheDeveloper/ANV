# 146 experimental Podman owner CLI and review checkpoint

Updated 2026-12-03. Goal ACTIVE; full cross-platform v0.1 release BLOCKED.
All 80 mandatory aggregate gates remain pending. Same branch and draft PR #2;
no merge, tag, publication, external posts or force push is authorized.

## What changed

The existing reviewed-change owner now accepts explicit `--podman-profile PROFILE`
with mandatory `--runtime-state STATE` for `work-changes-pty` and
`project-work-changes-pty`. This is callable experimental native-root Linux
AMD64/ARM64 code; it is not qualified public admission. The default Docker path
is unchanged. Other operating systems and identified WSL kernels refuse this
selection. The platform check does not substitute for authenticated service,
image, native custody, terminal, journal or kernel capability checks.

The adapter reuses the actual Podman PTY actor and the common snapshot, signed
plan and manual patch workflow. After verified guest termination, joined IO,
terminal restoration, frozen collection and exact product cleanup, it returns
known status 0..124. A known status 7 publishes the reviewed patch then exits 7.
Default Docker PTY status remains explicitly unverified. An unknown or failed
terminal/restore/cleanup outcome returns no files or status and publishes no
patch. The post-runtime signer/snapshot/plan/patch authority block is unchanged.

A refusal can report a validated nonsecret transaction identity and fixed closed
stage, preserving the underlying error class without printing raw causes. It
requires retaining the selected profile/state. Cancellation may leave an offline
guest containing copied public source and resources running. Automatic Podman
recovery, successful detach, foreground handoff and full cancellation cleanup
remain unsupported. A transaction or journal hint grants no cleanup authority.

There is no project key input, secret/environment projection, host source/home/
vault/socket mount, inherited supervisor handle, endpoint discovery, automatic
pull/elevation/fallback, proxy, telemetry, account or cloud dependency.

## Actual prior-source results

At operative head e2ba7d4473271409d00d01759472a706cadd4e30, all six private finite/
recovery shards and all four private PTY shards pass: 16 finite project cases,
8 PTY project cases (normal and genuine guest exit 7), and 2 actual fresh-process
unspent-seal cleanup-only recoveries. Their PR checkout
454610369aeb29fe3848c8b9aaca0c20f6d15ec9 has exactly the head's full Git tree
(e396f30c98c2bce3571b924de1a87220431e30a3). The ten original ZIPs, API sizes,
SHA256 digests, native observations and case rows are retained in
[the result index](146-145-normal-native-results.json). Inspection was by the
implementation author using existing rules, not independent native replay.
These tests used the private owner API and do not qualify this new CLI.

The same cohort finishes 31/33 jobs successfully: 21/22 ordinary jobs, all ten
new work shards, and the expected refusing full-product gate. The separate
ARM64 baseline `TestPodmanJournaledForward` still fails at command 124 after
terminal ACK; its fixture parent deadline is false. Exact native cause remains
unknown. [Original failed ZIP and diagnostic index](146-145-arm-baseline-failure.json)
remain separately retained. Passing work shards do not diagnose or erase that
failure, and no later API absence is substituted for a mutation receipt.

## Checks and independent review

The four native PTY shards now invoke the actual freshly built canonical CLI,
rather than the private API, through a real owner terminal. Success requires
actual OS exit 0/7, protected empty owner stderr, CLI hash binding, exact restored
terminal/resource/original identities, a native-bound fully done journal, CLI
patch bytes equal to an independently intended patch, and a separate Git-applied
exact tree. Existing subprocess, interrupt, geometry and test controls remain.
Managed build flags match the candidate recipe; actual candidate-byte equality
still requires artifact comparison. SIGTERM/WaitDelay in the fixture is a bound
on fixture failure handling, not product cancellation-cleanup proof.

Final local Go 1.27.4 `go test -race ./...` passes (guard 56.810s); `go vet ./...`
exits 0. The 32 existing Python controls pass in 4.592s; py_compile and diff check
pass. Actual native/provider tests skip locally without their dedicated root
fixture; no native result is inferred from compilation or unit tests.

[Backend review](146-backend-review.md) and [security review](146-security-review.md)
are independent bounded automated reviews with exact adjacent source manifests.
Both findings are fixed: Python Boolean/float equality could impersonate an
integer owner exit receipt (14 extracted controls now pass: 2 valid/12 invalid),
and help incorrectly described every PTY as Docker with unknown status. Neither
reviewer executed native/provider tests or certified the full product. The
backend manifest's contract and integration-plan hashes record the preparatory
snapshots; final status wording in those two files is implementation-author
documentation outside the security review's source scope. Source runtime hashes remain unchanged.

## Reproduction and next work

Run the existing `.github/workflows/podman-pty.yml` workflow on this branch for
both architectures and both `pty-legacy`/`pty-signed` shards. It provisions the
reviewed disposable native rootful prerequisites via the existing harness. The
underlying command is `python3 harness/podman_discovery.py ARCH OUTPUT
--managed-service --work-flow --work-shard SHARD`; use the workflow's pinned
image, privilege and setup requirements, not a production host. Finite/recovery
and all ordinary workflow families remain required. Downloaded executables are
not executed during evidence inspection.

First retain all four actual owner-CLI normal outcomes, then implement and run
both-architecture owner cancel/EOF/detach/unknown outcome/restore/foreground and
signer/plan refusal controls. Those must prove no patch, joined IO and exact
retained records/resources without retry or administrative cleanup substitution.
Qualified full active-cancellation cleanup and public Podman admission remain
unfinished; `podman_public_work_admitted` stays false.

Then complete portable trusted-app injection, equivalent native/VM/WSL2 backend
support, dependency installation and explicit network policies, separately
limited real Codex/Claude/generic agents, six final packages/installers/repro/docs
and final review. Full completion never means a Linux subset. Runner and test
account choices remain deferred by the owner; no credentials are requested.

## Review and speed guidance

Start with HANDOFF.md, docs/control/PROGRESS_AUDIT.md and RELEASE_GATE.json.
Review concrete runtime authority or missing whole-flow behavior before adding
another model or verifier. Keep the eight workflow families, required shards and
source bindings; avoid duplicate feature-push/PR runs or speculative reruns.
Exact 3/10/25-second implementation budgets are not owner-mandated constants;
any future finite budget change needs actual stage evidence, preserved receipts/
joins/no-retry rules and negative controls. No such budget change was made here.
The prior measured tool-hashing hotspot is real, but not proof of this failure's
cause and not permission to cache or omit identity checks. No reliable full-
product ETA is supported while these implementation and acceptance gates remain.
