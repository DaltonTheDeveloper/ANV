# Phase 186 coherent online workflow security review

Read-only review of the frozen guard, CLI, SSH online protocol, native acceptance source, pinned image wrapper/context and real-agent driver listed in the manifest (33 paths). Baseline `1491dee873ca35abff1fba48fb64a3d380288b5a`; snapshots and controls: `/workspace/scratch/anv-security-online-vj6l6zwd`. No shared implementation edits or new agents. No actual provider credentials, provider requests, external-target probing, Docker/daemon mutation, account administration or privileged execution were used. SSH tests used only synthetic loopback endpoints.

**Verdict:** no remaining concrete critical/high or blocking source finding in this bounded scope. Suitable to proceed to actual native qualification; this is not a claim that the online workflow, any additional platform, or the full product passed. The separate seven root policy/launcher/workflow files are independently reviewed by online_security_acceptance and are outside this report's attestation.

## Findings and corrections

**F1 — Medium, nft creation authority (fixed):** initial JSON used idempotent `add table` while treating success as exclusive ownership. An existing same-name table could be adopted/modified and later deleted. Initial/recreated tables now use exclusive `create`; chains/rules remain closed additions. The preserved initial source fails the explicit exclusivity regression; final source passes. Actual kernel EEXIST/collision qualification is still pending native execution.

**Cleanup completeness (fixed):** Docker network inventory absence alone did not establish disappearance of the original host bridge. Final code rejects a preexisting bridge before host policy changes, retains its native identity/index, and requires raw kernel name absence after network removal; leftover/reused links refuse rather than being removed/adopted. This was resource-cleanup truthfulness, not a demonstrated guest escape.

**Product integration corrections (fixed):** the first Codex wrapper required synthetic calculator/boundary files for every task and had different task/auth limits from the caller. Ordinary tasks now have no fixture prerequisite; only the explicit acceptance prefix triggers the fixture probe, and bounds agree. Codex external-container mode is fixed in the reviewed wrapper/config with no error-triggered weaker retry. ANV remains the authoritative sandbox; the wrapper alone does not attest ANV if an owner launches it elsewhere.

**Withdrawn concern:** the initial observer-netns bypass claim was incorrect: existing daemonCurrent already compared observer and daemon namespace identities, including net, before initial host mutation. It is not a confirmed finding or exploit. The final code additionally retains host-netns/daemon-pidfd custody for every privileged nft command and cleanup. An earlier producer/parser JSON-order note was already resolved in parallel root changes and is not an outstanding finding here.

## Composed boundary reviewed

The explicit online API leaves offline network-none/exact-environment wrappers intact. A narrowly typed public IPv4/TCP policy supplies fixed host mappings, with no runtime DNS/IPv6/loopback catch-all or HTTP proxy. It authorizes IP tuples, not exclusive domains on shared CDN addresses. A fresh exact-bridge host drop precedes all guest code; while frozen, original guest-netns filtering and native auth-tmpfs proof precede auth/source delivery. Host changes use a private transaction table, affect only the original owned bridge, and accept unrelated traffic by default. Tools/namespace FDs remain trusted-owner capabilities and are not inherited by the agent.

Provider auth is a separately declared limited-account exception, delivered by fixed stdin to a private 16MiB guest tmpfs outside `/work`; no host auth bind, ambient environment, argv value, image, workspace archive or journal token. Shared Codex API-key syntax rejects other structured key domains, but cannot prove account provenance or distinguish a project OpenAI key. The owner must supply the separate limited account; agent-readable auth can be printed/encoded, so literal filtering is not universal output secrecy. Project vault/key/original paths never enter the adapter.

Normal/cancel cleanup first revokes permitted egress, closes retained data/auth handles, and reconciles known immutable resources. Cleanup/close failures withhold results; unknown allocations retain state/firewall and grant no retry/recovery authority. Separate online markers cannot become legacy V1 intents. Uncatchable owner/daemon failure remains a retained unresolved outcome, not a completion receipt.

The CLI preserves signed projection/change-plan and final patch publication, pins image/profile/policy/auth identity+bytes, forbids public token inclusion and never applies the returned patch. The distinct SSH online protocol requires explicit Docker-only server enable and a fixed protected policy digest. The same pinned connection confirms worker/config/policy/source-free capability before the single-use auth callback. Secret framing is separate/bounded/canonical; request, nonce and policy bindings, genuine EOF, SSH success and final local transport binding are required. V1 bytes omit the new optional field and unsupported/null/ambiguous configs refuse.

The real-agent driver performs file-only closed calculator patch replay with empty hooks, then executes model-written code only in a fresh offline guarded retest with original trusted tests. Raw streams/patches remain private. Success-shaped JSON alone is insufficient if final persistence fails: actual producer exit zero and successful evidence publication remain required.

## Actual independent checks

All Go commands used the cached `/workspace/scratch/toolchain/go/bin/go` with GOTOOLCHAIN=local, GOPROXY=off and GOSUMDB=off; no dependency fetch.

- Frozen CLI local/remote seams under race: PASS 1.347s.
- Five synthetic SSH/client/auth-frame groups plus legacy canonical-config checks: PASS 1.623s. Root worker branches were not run.
- Independent callback cancellation/error/byte-identical-profile-replacement controls: PASS 1.100s; no request/auth sent, token cleared, transport joined, zero result.
- Frozen guard policy/firewall/inspection/tool/unknown-close groups under race: PASS 1.180s.
- Independent auth-mount positive plus eight unsafe-shape mutations: PASS 1.018s.
- Preserved initial nft source fails exclusive-creation regression; restored final source passes. This is source regression evidence, not kernel execution.
- Native receipt-format unit: PASS 1.051s; actual root native acceptance was not run.
- Three unprivileged inert archive/file-only patch controls: PASS 0.032s; no returned code executed on host.

Logs and scratch-only test source accompany the snapshots. Initial local tooling/import setup failures are preserved separately and are not product failures.

## Remaining qualification

Actual native AMD64/ARM64 nft/Docker created/live schemas, owned table collision, egress positives/escapes, auth memory/cleanup/cancellation, and root SSH worker protocol remain to run. DNS/IPv6/metadata attempt-failure facts are supplementary unless matching outside reachability is established; exact native policy predicates and public/private TCP positives are separate evidence. Actual authenticated Codex model/tool edit/test and fresh offline retest require an explicitly provided limited provider account; none was accessed here. macOS/Windows/WSL2/VM/no-share, other profiles/architectures, PTY/recovery and all 80 full-product gates retain their separate requirements. No merge/publication or completed-subset declaration is authorized by this report.
