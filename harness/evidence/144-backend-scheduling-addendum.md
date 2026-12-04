#144 backend scheduling addendum

Static read-only comparison of all8 workflow files against2725bdec95eabf7fcdf5c115b63da224e64febcc. PyYAML BaseLoader preserves the literal on key/scalars; canonical job dictionaries and remaining workflow fields were compared independently. No jobs, matrices, steps, commands, permissions, dependency structure, runner selection or timeouts changed. All8 normalized job dictionaries compare equal. Exact old/current file and normalized-job hashes are in the adjacent manifest; current source copies are retained in `/workspace/scratch/anv-144-backend-scheduling-source`.

Every workflow now triggers push only for main, retains unfiltered pull_request and workflow_dispatch, and sets cancel-in-progress:false. Its existing event/ref-specific group is unchanged. Feature-branch push no longer duplicates the PR family; PR2 still selects every existing job. Main pushes and explicit manual runs retain the full family.

This protects an already-running run from cancellation by a newer run in the same group. GitHub concurrency does not promise FIFO or retention of every pending run: a newer pending run can replace an older pending run. Different event/ref groups, including manual versus PR, can still run concurrently. The new headers cannot retroactively change already-triggered143 workflow behavior or cancel duplicate families already launched; record actual run outcomes separately.

Only scheduling policy changed. This creates no passing backend evidence, waives no failed job and does not prove the earlier timeout's cause. Native/VM/WSL2/online/full-product gates remain unchanged. No hosted API/provider, tests, retries, commits or implementation edits were performed by this reviewer; only this requested evidence addendum/manifest were written.

The existing144 image review remains byte-for-byte unchanged: report SHA256dec14cb9d9f721607287e9a3ec108b12dfe8d36c30066929248af88d434e1cd9 and manifest SHA256e83f6c33c903f302959c6d09532a56b189270a5c7c4d278fe92e4e47b7c30e17. No unresolved blocking finding in this bounded scheduling diff.
