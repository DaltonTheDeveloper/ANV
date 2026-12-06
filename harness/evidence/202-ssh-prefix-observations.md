# Phase 202 first rejected SSH prefix observation

Root authorized this slice after the current public job-log search found no known sudo/PAM/session/shell/runtime warning and the native readiness failure still had no complete worker record. The existing native cause remains unknown. No artifact or historical job was reopened for this implementation.

The finite client now keeps optional facts about only the FIRST nonempty SSH stderr Write. The original sink closes the owned connection and rejects first. Only afterward the observer classifies and SHA256-hashes at most the first 512 original bytes. It stores a fixed class, prefix byte count (1..512), lowercase 64-hex digest, and whether that prefix covered the whole first Write. There is no raw-byte copy/retention, chunk joining, raw rendering, new runtime file/FD/channel/option, retry, suppression or acceptance.

Classes describe literal prefix shapes, not proven emitters: complete canonical worker record; full worker marker with no completed bounded record line; generic ANV; sudo lecture/warning; known PAM/session/home warning; shell warning; Go runtime; Go HTTP/default standard-log prefix; other. Incomplete unknown signatures remain `other`. The partial-worker class alone does not establish that later bytes would complete a valid record. Fixed leading CR/LF may be ignored for known text-class matching, while hash/count still cover the exact original bytes. No private body, path, hostname or dynamic value is returned as a class.

The new accessor returns a checked copy separate from both existing failure accessors. `Error`, `Unwrap`, Err membership, legacy/original stages, guard predicates, same-connection Ready and lazy callback ordering, budgets, transport/resource actions, worker/stdout/success protocol and original nonempty-stderr refusal are unchanged. The existing failed-probe schema adds this optional observation. Strict Python validation checks exact fields, enum, digest/bounds, boolean coverage and complete-worker consistency; the unchanged parent validator still binds the whole public probe receipt by exact byte length/SHA. These are failure observations, never result, cleanup, recovery, credential or product authority.

The inner prefix byte count/hash describe a bounded transport Write prefix. They are explicitly distinct from the outer failed-probe stderr length/hash. Whole-first-Write coverage is not whole-event/record coverage or causal proof; SSH chunking can leave signatures unknown.

Focused validation (no broad historical replay):
- Go race controls for changed remote prefix/refusal and probe code passed: remotework1.204s, readyprobe1.023s.
- New inert Close-hook control mutates the caller-owned buffer during Close, then requires the changed hash/class; this proves inspection as well as publication follows rejection/close. Controls also cover zero Writes, no later chunk joining/overwrite, exact 1/511/512/513/8192-byte bounds, tail-insensitive prefix hashing, copied accessor/no alias, closed classes, malformed metadata and raw-body privacy.
- Existing controlled local SSH refusal test now checks optional prefix facts while retaining zero auth callback/request delivery on pre-Ready failures and original Err/Refusal bytes. This is synthetic-peer transport coverage, not a native guarded-worker qualification.
- Two meaningful Python nested-observation/privacy/schema/receipt-hash controls passed0.010s. Tampering a well-shaped prefix digest in the saved receipt fails the existing parent hash binding; duplicate/unknown/private fields and invented authority are refused.
- Changed remotework/readyprobe vet passed. Readyprobe binaries crosscompiled for WindowsAMD64 and DarwinARM64 with `-run '^$' -exec /bin/true`, each0.003s; no target-OS execution occurred.
- Existing source/test closure already covers all10 paths; no workflow/contract registration change needed.

Limits: no native root/backend/daemon/provider/model/target-OS execution; no current SDK/user-data raw capture; no native cause established. Fresh native evidence is required. Independent review requested from security_review against this frozen source. No commit/push by this agent.

Manifest: `/workspace/scratch/anv202-rejected-ssh-prefix-source-hashes.json`
Manifest SHA256: `64b0e2d726d17f43c8488ef69ad20e4faffcd909312f02a4d5dc9e6c84195760`
