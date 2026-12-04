# 131 independent bound-slave implementation review

Read-only review of the uncommitted delta over `a8c650016dbd8b95408616b71e347642102a7221`. Initial and fixed source snapshots, independent control source and before/fixed logs are retained in `/workspace/scratch/anv-security-bound-slave-829i1o77`. No product edits, Docker/daemon connections, privileged operations, project credentials or delegated implementation occurred. This reviews a finite implementation delta, not the full product or actual native qualification.

## Decision and scope

No unresolved confirmed product defect was found in the reviewed delta. The parser admits private guest propagation or exactly one canonical nonzero `master:N`; the slave branch requires exactly the original host `shared:N`. It rejects mixed/shared/duplicate/unknown guest tags, noncanonical/overflow IDs and mismatched host association. Native capture retains guest propagation with the original host string; every current gate compares it again alongside the existing held tmpfs/device/inode, namespace-local mount IDs, original process/birth/namespaces/cgroup/freezer and daemon checks. No volume options, default Work, journal, Podman policy, capability, network, host mount or namespace helper were changed by this delta.

The source-free fixture uses only its fresh acknowledged fixed-sleep container/volume. Before freezing it executes a UID/GID65534 fixed mount syscall requiring EPERM. If native capture succeeds, the separate administrator control checks altered-expectation refusal, creates its own 4KiB child tmpfs and a valid UID/GID65534 regular marker, proves the expected guest propagation/absence, requires exact kernel EXDEV plus guarded no-data/no-absence reads, and requires child-specific current refusal and nil collection. Plain owned unmount/removal is attempted once; errors fail. Restored current is required before original handles close and ordinary acknowledged cleanup. These paths were inspected and compiled here, not executed with root/Docker.

Conditional boundary from review130 remains mandatory: a slave can receive host child mounts while guest tasks run. Candidate/current checks can withhold export but cannot undo earlier guest access. The existing trusted owner-host/daemon must not inject sensitive mounts or content during the session. No isolation from host-originated events, hostile same-UID host processes, or complete host writer exclusion is claimed. The planned design documentation must explicitly describe this before qualification; at the initial/fixed source snapshot that documentation update was still pending. Private setup would be necessary for a stronger host-originated propagation exclusion claim.

## F1 — Medium, mandatory positive omitted from qualification gate — fixed

Initial `harness/reviewed_workspace.py` recorded `native_capture_pass=false` and the derived mechanism-controls flag but could continue through capability/cases to overall qualification. A diagnostic-only original capture did not execute the new mechanism controls. Later distinct resources succeeding is insufficient evidence that the mandatory original source-free controls ran.

The unchanged independent synthetic control executes only the actual pre-case driver AST with all OS/command boundaries replaced by finite stubs. A valid true capture remains positive; a metadata-only false capture without propagation controls passed the initial preflight. This is a reproduced prerequisite omission, not a claim that a full actual workflow was forged or run.

Root fixed the producer to preserve the full observation and flags, then require `native_capture_pass is True` before capability or project/case work. The same control now rejects false capture while preserving the true positive. The receipt helper intentionally still accepts valid diagnostic-only observations; the qualification producer rejects them. Initial driver SHA256 `6a0aee5da0ac59dd26c6e18e4f181a8645de23dc0524ed839027c52454fc9831`; fixed driver `7da9133b34b7661262e80f4c6b5195269380aba11aa57d3af32e1ea0c52b3c57`. Before/fixed logs are separate.

## Actual local verification

- Copied-snapshot focused Go race test: `go test -race -count=1 -run '^TestReviewedWorkspace(MountDiagnostics|PropagationBinding|DockerMetadata|ListenerAndMounts|CandidateEnvelope)$' ./internal/guard` PASS1.029s.
- Independent `TestSecurityBoundSlaveClosedGrammar` race control PASS1.017s. It covers private/bound positives, ID edge cases, malformed/overflow/foreign/duplicate/mixed tags and exact host association, plus unchanged required flags, quota, UID and child-mount refusal.
- `python3 -m unittest -v test_reviewed_controls` PASS5groups0.158s in the copied initial snapshot, including pipe/PTY transcript and existing publication-fault controls.
- `python3 security_propagation_controls.py INITIAL_SNAPSHOT`: synthetic receipt positive +15 independent corruptions refuse; false-capture qualification preflight accepted=True (before finding).
- Same script against current fixed source with `--require-fixed`: positive +15 corruptions pass; false-capture preflight accepted=False. It does not execute the full driver, any downloaded binary, command, daemon or Docker operation.

Go1.27.4 linux/amd64, local UID1000, offline toolchain/dependencies. New native root controls, actual private/slave ingress behavior, mount denial, cleanup and full stream/PTY workflows on both architectures remain unverified by this reviewer. Prior097d7ca receipts remain failed capability observations, never relabelled. All80 completion gates and other platforms/VM/WSL2/online/Podman scope remain pending.

Exact source/control hashes and command results are in `/workspace/scratch/anv-131-security-bound-slave-implementation.hashes.json`.

## Narrow final scope/source refresh

The final documentation update now explicitly distinguishes private from one-way slave propagation in SECURITY.md, USER_GUIDE and NATIVE_REVIEWED_WORKSPACE.md. It states the trusted host must not introduce sensitive mounts/content while live, that refusal cannot undo prior guest reads, and that hostile host writers remain outside scope. This satisfies the earlier pending scope clarification without claiming host-originated event isolation.

The fixed synthetic mount-denial probe checks its owned directory removal before emitting the EPERM positive. Unexpected successful mounting still fails, now checking both its owned plain unmount and removal. This follows the separate backend review finding; my follow-up is static confirmation and fixture compilation, not a new actual mount-denial run.

The administrator ingress fixture now also opens the known synthetic marker through the original held guest-view FD (no NO_XDEV intentionally for this separate positive). It checks regular/single-link metadata via frozenStat, UID/GID65534, same device/inode as the host-created marker, and exact expected size; reads only the known bounded payload through its own CLOEXEC proc-FD reopen; and closes both handles before unmount. A private guest must return raw ENOENT. These are test-only known synthetic bytes, not a product candidate-reader relaxation. Product NO_XDEV/current/nil-map refusal remains unchanged.

The receipt now requires a typed guest_marker_visible boolean matching the recorded original guest private/slave role. Independent updated controls pass a slave positive plus16 corruptions, preserve F1 false-capture refusal, and pass a private marker-absence positive plus three wrong-visibility/type negatives. The focused receipt unittest passes0.007s. Go race TestReviewedWorkspacePropagationBinding passes1.024s, compiling the new root fixture. The probe package compiles (no tests); no positive root/guest runtime behavior was executed. An initial unittest invocation from the snapshot root had an import-path error; the correctly scoped harness-directory invocation is the passing result above.

No additional confirmed defect was found in this small delta. The original report and manifest bytes are preserved separately as .pre-refresh files; source/control hashes are refreshed below. Actual two-architecture root controls and whole stream/PTY qualification remain pending and are not inferred from compile/offline controls.
