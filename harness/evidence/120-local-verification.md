# Reviewed manual create/edit/delete implementation

Implemented from base02c6ca6: canonical owner-digest-bound change plans, portable
component aliases/limits, create/edit/delete Git patches including empty files,
and separate-copy export. Four new owner commands support legacy or signed V2
snapshots without an unlock key. Existing stage/work schemas and guard policies
are unchanged. Sandbox create/delete and Engine path-status admission are disabled.

The closed candidate/ancestor directory reader uses bounded ReadDir rather than
unbounded WalkDir collection. Only raw checked Lstat ErrNotExist means absence;
read/permission/type/link errors refuse. Present empty bytes use map membership;
an all-authorized-deleted result is valid. Root metadata names are reserved
case-insensitively, including directory prefixes. Output is exclusive and never
applied to original files. The input copy must be quiescent; no atomic/live-tree
or original-mode guarantee is claimed. Cancellation is checked before publication
and between bounded operations, not retroactively after output creation.

Actually executed locally:

- Final `make verify GO=/workspace/scratch/toolchain/go/bin/go`: PASS, Go race,
  vet and build; full-product schema reports80 pending cells. The final source
  includes cancellation and reserved-prefix corrections.
-18 Python harness/source-archive controls: PASS. Shell/Python syntax checks pass.
- Focused product Go race groups cover plan schemas/digests/aliases, actual Git
  whole-tree create/edit/empty-delete interoperability, original retention,
  all-deleted/present-empty results, native link/socket/type/text/size refusals,
  signed-authority/downgrade/key rejection and cancelled-publication refusal.
- A locally compiled native Linux candidate-recipe binary runs the complete
  developer demo and the native driver's real migrated/signed-project command
  fixture. Git applies only to a separate synthetic copy; original bytes remain.
 120-local-native-cli.json explicitly records dirty-checkout base and source
  hashes, not a fictitious hosted/source-commit qualification.

Reviews initially reproduced a Medium cancelled-publication defect, Low reserved
metadata aliases and a residual reserved-directory prefix. They also found
test-only inherited Git authority, skipped-child evidence and optimized-Python
false-positive risks. These are corrected and independently rechecked. The
initial, intermediate and final reports remain separate.120-review-bundle.json
indexes a compressed content-addressed archive of captured source/controls/logs;
uncopied related context is explicitly hash-only, never claimed as captured bytes.

The new native driver requires actual link-child passes and socket children on
Unix, executes the signed manual flow through every actual native candidate,
and applies/checks its patch in an isolated Git copy with inherited GIT_* removed.
Assembly requires the explicit manual-flow result. Docker PTY builds now use the
canonical Linux candidate recipe; exact export-negative phases and target exec
start/final-pause/death ordering are enforced. These harness changes are reviewed,
but require fresh actual hosted results and downloaded-byte comparison.

No six-native/current-source Docker/candidate-byte qualification is claimed yet.
Historical8d9f6d7 results117–118 remain pinned and do not qualify changed source.
All80 full-product gates remain pending; the goal is ACTIVE and release BLOCKED.
