# 136 isolate Podman identity diagnostics and bind verifier source dependencies

Baseline `581307a9d2c5e6a96558108349e5c372db14f7ce`.
The verified native coding milestone135 stays pinned to tested source94db03a.
This operative increment requires fresh affected CI and candidate bytes; it does
not inherit the historical artifact proof or make overall CI green.

## Observed failure, unchanged policy

The actual94db Podman AMD64 fixture refuses its frozen leaf-alias test at an
earlier `changed native process/service identity` guard. Its exact cause remains
unknown. Three predicates were collapsed into that message: retained process
lifetime, authenticated service continuity, and native service namespace mapping.
The increment gives each the same prefix plus a fixed closed suffix, preserving
the original left-to-right short circuit, arguments and return values. Every
other kernel.go byte is unchanged. No deadline, policy, cleanup or retry changes;
the alias assertion remains untouched. The next actual failure can identify the
first refusing predicate; it cannot retrospectively diagnose the earlier run.

## Completion-source integrity

The common source fingerprint/dirty-tree check now also covers the main candidate
verifier, its reviewed_candidate.py helper and test. A future change to those
acceptance dependencies must invalidate relevant prior proof, even if application
files stay unchanged. No platform, backend, profile, attack assertion, requirement
or status is removed. All80 aggregate product cells remain pending.

The regression creates real isolated Git blobs/trees containing the three
dependencies, changes each separately and requires the source digest to change.
Independent controls run the actual test: fixed paths pass; omitting each path
individually fails its digest inequality, while the other two keep the source
nonempty. Omitting all three reaches the existing empty-source safeguard because
this small fixture contains only those dependencies. That different failure is
preserved accurately; none of these unit trees represents native product proof.

## Validation and review

```sh
go test -race ./internal/guard ./cmd/anv -run 'Test.*(Podman|Kernel|Native|ReviewedWorkspace)' -count=1
python3 -m unittest discover -s harness -p test_completion.py
```

Local Go1.27.4: guard36.738s andCLI1.247s PASS. Ten completion tests PASS0.807s.
The executor remains non-root; no actual Podman/Docker admission is qualified
locally. [Independent bounded review](136-security-review.md) verifies exact
diagnostic normalization/order and the real Git omission controls, with no
confirmed defect. Original source/control/log hashes and a small replayable
bundle accompany this report. No new broad/native runtime or eleven-artifact
proof is claimed by that review.

Next: run the existing hosted normal/backend/publication and native/legacy/new
workflow regressions; preserve any failed prelude unqualified. Fix only an
evidenced cause. Existing Podman transport/custody/journal components still need
complete owned teardown/recovery and generic stream/PTY integration before public
Work admission. Required VM/WSL2/native/online/package/review work remains open.
No merge or publication.
