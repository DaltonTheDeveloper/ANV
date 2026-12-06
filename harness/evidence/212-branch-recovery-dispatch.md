# Run native recovery prerequisites without merging

Actual dispatch of newly added recovery-process-native.yml at652cae1 returned HTTP404 because GitHub had not registered that branch-only workflow on the default branch. It created no native run; later commands in that shell chain did not run. No credential, hardware or user intervention is required for this routing issue.

The existing dispatchable reviewed-workspace workflow now has a false-by-default run_recovery_process_only option and calls the exact same-commit local reusable workflow. Required explicit architecture is checked before actions; worker-installer-only and Node-only retain precedence; policy/real-agent/default matrix jobs are excluded and no secret is inherited. The new callee adds only a typed workflow_call input. Contents-read permissions, concurrency, actual native test/producer validation and all old default job bodies remain unchanged. Native invocation is documented in docs/RECOVERY_STATUS.md.

Independent review found no blocker:1152 prior-mode comparisons,64 manual priority combinations and8 inert quoted architecture shell cases pass. Exact3-source hashes and review are adjacent. No native/provider/package/SDK/history execution occurred in review. The routing-only commit skips duplicate push/PR baseline CI; its actual affected validation is the explicit native AMD64/ARM64 manual run. Canceled/skipped baselines never qualify an aggregate gate.

The separate Podman failed-pair manual followup was successfully dispatched at652cae1 as run47611197419 after the404. Its native results and root cause are pending. All80 completion statuses remain unchanged/pending, no merge/publication. Concurrent trusted-application code remains preserved and unstaged for composed review/native acceptance.
