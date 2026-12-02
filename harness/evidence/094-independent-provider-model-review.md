# Bounded provider-mode journal model/storage review

## Scope and result

Reviewed the three-file uncommitted model/storage increment over `52848bc60d9970a1ada3f6286710c9822b73c557`. Read AGENTS.md, PLANS.md and `/workspace/scratch/anv-provider-mutation-gates-design-review-52848bc.md`. Copied the baseline plus only podman_journal_model.go, podman_journal_store.go and podman_provider_model_test.go into `/workspace/scratch/anv-provider-model-review-d17zqvhh` before testing. Initial/final scoped hashes match; shared HEAD remains the baseline at this checkpoint. New provider.go/operations wiring appeared later in the shared tree and is **excluded** from this report and snapshot. No shared edits, delegation, provider/daemon/network invocation, privilege, credentials, commit or push was used. All controls are synthetic private-file/model tests and preexisting own-child storage tests.

**No confirmed correctness or boundary defect was found in this bounded model/storage increment.** This supplies metadata ordering/state only, not a provider producer, request-before/after proof, receipt authentication, no-further-action barrier, recovery or public Work/source/auth/cleanup admission. Actual provider wiring, per-request fault/kill traces and native service qualification remain separate mandatory work.

## Safety and compatibility checks

The opt-in provider marker is valid only in the exact first post-intent slot and cannot be added to a later retrospective/native history or a recovered writer. Replay starts from an empty state and derives provider mode only from this explicit marker; presence of Parent/native locator does not infer it. Mode persists across subsequent transitions and rejects every remove/absence/done event, including on loaded or failed-return histories. Legacy parent-only start ACK and legacy exec pair are refused in provider mode, while historical metadata parsing/transitions remain unchanged.

The omitted-empty execution_id field is appended after existing fields and allowed only on provider exec-create ACK. Canonical re-marshaling rejects explicit null/empty-present, duplicates/escaped-equivalent keys, case changes, wrong types, unknown fields and noncanonical encodings; semantic validation requires a full lowercase64hex receipt and the proper current known-CID/native-start history. The explicit exec receipt appender carries that one ID; generic append supplies an empty receipt and cannot synthesize its ACK. No argv/input/output/env/error/native handle is serialized.

Four separate stages retain one active execution: create begin → created-ID ACK → start begin → terminal ACK. Start consumes the retained acknowledged ID; no ID is supplied by that start event, and terminal clears the active ID only after its expected pending stage. Pending stages block overlapping exec/pause/unpause operations. Previously seen execution IDs stay in bounded history and are refused on reuse. Copy-on-ACK appends history into a fresh slice, so updating the new history does not mutate the prior state; this is not a public mutable-state snapshot or concurrent-caller contract. Known CID/binding cannot be replaced by receipt fields. These are recorded caller claims until a future provider independently validates actual ID/CID/config and native facts.

The marker costs one record. Exec-create begin reserves all four exec records plus the five preexisting reserved cleanup slots, and the remaining stage checks retain their appropriate capacities. The real reachable120-record boundary refuses a new exec before creating pending metadata, sets blocked without poison and preserves a valid current prefix. Five future cleanup slots remain reserved but deliberately unusable by provider mode in this phase. Existing128-record,4096 ordinary/20480 native/16384 nested-locator caps are unchanged. No new sidecar, repair or pruning occurs.

All new appender paths use the existing exclusive create/private/native identity/full write/sync/close/directory-sync/full-prefix replay before in-memory state advances. Seven exec-receipt publication faults leave the original writer poisoned, its pending create stage intact and active receipt unpromoted; all later mutation-stage/cleanup/completion appends refuse. Partial/poison evidence remains and load refuses it. Complete canonical bytes may survive a failed return when poison cannot be written; fresh load may expose their metadata claim, but recovered mode blocks every forward stage, while provider mode independently blocks every cleanup/completion. A visible marker/ACK does not prove a successful original return or a dispatched/completed provider request.

Legacy golden14-record bytes continue to pass the existing unchanged compatibility controls. Independently generated a canonical pre-extension native ACK using the exact52848bc implementation and confirmed the new parser/marshaler preserves its exact bytes and omitted execution_id. Applying it retains legacy provider=false without execution history. Old/new compatibility is not an automatic upgrade or permission to interpret an old native locator as provider ordering.

## Independent commands and outcomes

Go `/workspace/scratch/toolchain/go/bin/go`, Go1.27.4 linux/amd64. Test/build subprocesses clear inherited ANV_* and set GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off. Race tests use CGO_ENABLED=1. All commands run only in isolated snapshots.

- `go test -race -count=1 -v ./internal/guard -run '^Test(V2ProviderProtocol|V2NativeStart|V2Journal|Journal)'` — PASS, exit0,13.830s. All four new provider model groups, existing native-start/V2/V1 storage regressions and their fault/capacity/cleanup/failed-return controls execute.
- Exact old snapshot generator: `go test -count=1 -v ./internal/guard -run '^TestReviewGenerateOldNativeRecord$'` — PASS, exit0,0.006s. This produces a synthetic native record from pinned52848bc, not from the new implementation.
- `go test -race -count=1 -v ./internal/guard -run '^TestReviewProvider'` — PASS, exit0,2.447s. Independent controls cover old-native canonical byte equality; all11 marker/volume/container/start/exec prefixes closing/reopening as inert recovered provider histories; every generic/specialized forward append refusing without changing a valid prefix; cleanup refusing/poisoning; and marker sync/root loss with unavailable poison leaving the original writer unpromoted while complete visible marker bytes reload without forward/completion authority.
- `CGO_ENABLED=0 GOOS=OS GOARCH=ARCH go test -c -o review-builds/TARGET ./internal/guard` for Linux/Darwin/Windows, each amd64/arm64 — all six PASS, exit0. These are compile checks, not six-platform native execution or Darwin CGO/keychain qualification.

No new per-request process-death/native provider-order matrix was implemented or run by this reviewer. Earlier qualified component tests stay separate and do not qualify the new producer or eventual recovery. All80 full-product complete-scope gates and remaining VM/WSL2/PTY/network/online/package requirements remain unchanged.

## Exact scoped source hashes (SHA-256)

```text
bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4  internal/guard/podman_journal_model.go
7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64  internal/guard/podman_journal_store.go
06bcce7ae829064f89ab5d07cd574b072b50ae295c75ed2041d46638461e81f7  internal/guard/podman_provider_model_test.go
```

Pinned baseline context hashes:

```text
779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795  AGENTS.md
d52bb3443a91eb5148a4f1f28b470e4d54f2421baf3c3bfc204eb792535d284e  PLANS.md
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
73d2e3456e070e3f79a723e1ab760f36ff16332dffcc58a935eaae8a2f20f465  internal/guard/retirement.go
0c3873ddd86dd645872f838fc0ec57bd644395fb8e9efebbbae303c101cde1c2  internal/guard/testdata/podman-v2-legacy-4c772ad.jsonl
```

## Preserved reviewer sources/results (SHA-256)

```text
85c7b4041b9ab740f5dbe1e77bf9e80c8e2b9cf7f5c330a76a883cf4a8b88a31  /workspace/scratch/anv-provider-model-review-tests.log
5d4a0ddfde5afb3f6a8d67d3cbd06097c0a9215269cbc4ac64ca074312356876  /workspace/scratch/anv-provider-model-review-independent-tests.log
e56222c898ac0908897061d205fe157658568e8a09f0236e42ed5bc4a8c0c34b  /workspace/scratch/anv-provider-model-review-compile.json
10dad67fefdd46cee4add50e33ee58e5748c558643bb0cad657c67d624dc3b39  /workspace/scratch/anv-provider-review-old-native-control.json
c5470d5ccf6a1e97d0dc091b1df23b2276ba8a8b550cbddb452597cad824231c  /workspace/scratch/anv-provider-review-baseline-native.json
a24dd6215e0d3d6be1bd6241af7d6d2bca6c210201e0224bc602f71450ed1c6e  /workspace/scratch/anv-provider-model-review-d17zqvhh/internal/guard/reviewer_provider_model_test.go
b0f762b33afd5a82737c60fdb678b2fb4759aef74899e663218f58b52baac9ca  /workspace/scratch/anv-provider-old-model-r1hr0l9c/internal/guard/reviewer_old_native_record_test.go
```

Full initial/final scope and evidence manifest: `/workspace/scratch/anv-provider-model-review-manifest.json`. Source outside these three files, especially the later provider/session/operations integration, is not covered by this model report.
