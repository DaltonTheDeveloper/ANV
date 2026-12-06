# Phase161 early backend/core review

Read-only design review against committed `ae9f4538b55e802559a7bc8ecc251cbdf6de5592`. Implementation is in progress and is not approved by this report. No edits, tests, provider/CI operations or delegation. The refined direct three-result execTTY design is reasonable: it has one production caller, already requires state.work, and needs no unused legacy wrapper or mutable mode flag. Result acceptance remains 0..124.

The proposed execBlocked handling is valid. Current g.current, transitionLocked/transitionPrepared, sealWorkCleanupLocked and capsule removal do not require that flag false. It may remain true throughout rejected TTY pause/seal; the held mutex prevents another exec and the handoff irreversibly closes admission. Do not clear it merely to permit cleanup, and do not change earlier fatal/unknown return paths. Unlike the prior finite branch, TTY already performs a full post-ACK native gate immediately before its range check; keep that order.

Construct the private tty=true rejection witness only at that final branch, after attach IO/control/watchers join, terminal.finish succeeds, exact API terminal inspection succeeds, terminal ACK returns successfully and its full native postgate succeeds. Match id/candidate/code 125..255, genuine raw-stream 101 metadata and empty captured out/stderr; reject unknown/cancel/deadline classes. Finite witnesses remain tty=false with multiplexed metadata. Test both cross-mode and cross-wire permutations, not just the status number. Visible ACK bytes or result.terminal populated before a later failed gate cannot substitute for successful return provenance.

Hold the same g.mu through recognition and rejectedWorkCleanupLocked. Capture ownerCtx before g.context; actorCtx stays responsible for live pre-pause/native checks, while the seal uses the original still-valid caller context so intentional lifetime revocation cannot self-cancel c.current. No Background context before a complete capsule returns. The normal 25s independent remove/retirement/checked-close helper may then run exactly once; a later caller cancellation still yields no result and does not turn this into general active-cancellation cleanup.

The actor's error defer should clear only the result and decorate the policy error, leaving a successfully transferred capsule owned by the caller. Earlier failures always return nil capsule. WorkSession must consume/close it before generic error handling, as finite mode already does. No actor pump/resize callback may touch terminal or g/j after attach returns. Terminal.finish currently stores its close error and is idempotent, so later outer finish must retain that behavior rather than reclose reused descriptors or overwrite a newer owner's terminal state.

Only the surviving private completed marker may set ownerPTY.CleanupCompleted, using a direct marker assertion after workPodmanTTY returns. API-root or outer terminal-finish failure must replace that marker and withhold a completed claim. Invalid proof, pause/seal/DELETE/retirement/done/closure failure must not retry or gain a successful result. Keep Err-class policy refusal and actual owner exit 1, never guest 125..255 as CLI status. Already streamed guest TTY bytes cannot be recalled; the guarantee is no returned files/status/patch or accepted completion/export footer, not empty terminal output.

New native shards need explicit closed classification/counts and three fresh owner/PTY cases each. Preserve raw transcript offsets/hash, real EOF/process joins, exact restored terminal state before fixture repair, no owner result/footer, original source and exact resource sets, and a native-bound terminalACK→pause→seal→cleanup/done chain. Earlier acknowledged resize pairs must remain valid/bound, so the finite validator's blanket no-resize rule cannot be reused. Canonical image/TX and original profile/service bindings stay mandatory. Numeric mode codes are fixture expectations unless separately observed through a trusted receipt; do not invent verified status fields on a refusal.

Keep all old normal/authority/retained-refusal cases and accepted 0/7 positives. The driver currently uses one aggregate 900s deadline across fresh case processes; three cases must all complete within it, with the existing 45min job/operation limits. First failure stops the tail and retains the failed fixture. Neither design nor local synthetic controls establish timing or both-architecture native success. Useful controls include mismatch/private-proof/cross-wire rejection, sticky blocked flag, cancellation before handoff, fatal IO/restore/ACK/native failure, capsule closure on every outcome and outer closure overriding completion. Do not retry source160 CI or reinterpret prior failures.

Committed baseline SHA256 values:

```json
{
  "internal/guard/podman_exec_tty_linux.go": "f1f163702eaeb2fd92719eea98ac2420308579aa7613315976c728a02c4715e3",
  "internal/guard/podman_exec.go": "a784fd54b31207d37a1b1fa9ac650e7529872414c414dd886c275c7faeef52a9",
  "internal/guard/podman_provider.go": "53b326148528a5c568f27b0bf0a8d6874ffbec6ec8958681f0c056fa8b14b51f",
  "internal/guard/podman_operations.go": "aac1033aaf8db738ea0c9b9e6fcb674f74e90d13e467f7f85b7659edf24557de",
  "internal/guard/podman_work_cleanup_linux.go": "48337ee17f8ac3f84abf38eaff233e638225377dafdaac71de45c0a9e08c93af",
  "internal/guard/podman_work_linux.go": "42fd4d00bddb1d8aa1fec5a0b9dbb4a6a75bd889c8b8b62a992690045c5f52c1",
  "internal/guard/podman_terminal_linux.go": "5e829db0487f3d614d61124b66a7e244101c8cd881b281e3beddc261488a0a4b",
  "internal/guard/podman_owner_linux.go": "851dd9ab2ee0cb5cf38b4320d731930eaa02f3b8e17250064b4c09ed214d05a4",
  "harness/podman_work_pty.py": "198a49d0576c5a13745b03cdc2ba88b792fdbf77bc2c8984b460da4e5f965abe"
}
```
