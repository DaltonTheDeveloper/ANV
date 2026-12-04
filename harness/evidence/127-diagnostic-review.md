# 126 fixed-diagnostic-only review

Read-only comparison of current uncommitted source against `55a24c518c6e44ede4e3731984af4e5cae874604`. Only `internal/guard/work_changes_native_linux.go` changed, SHA256 `d5ef453a83cf997d50c9a91bbdd0a94ce7097836d8804d1bffa906de5cc3fd0a`.

Independent line-diff control verifies exactly 49 replacements: `return Err` or `return nil, Err` becomes the same return arity plus `workRefused` with a fixed bounded literal. Every other byte/line is unchanged. Thus conditions, calls/arguments, commands, deadlines, policies, handle ownership and cleanup order are unchanged. `workRefused` wraps the same guard sentinel with `%w`; refusal classification and errors.Is remain intact. Diagnostics include no dynamic PID/path/error body/project/key data. Success branches are untouched.

No finding in this bounded diagnostic diff. Static source/diff control only; focused tests are being run by root and are not independently attested here. No daemon/provider calls, edits or privilege changes. The first hosted source remains failed/unqualified; precise refusal branch and new hosted outcome remain unknown until the next actual receipt.

Exact before/after bytes and machine-checked proof: `/workspace/scratch/anv-126-backend-diagnostic-55a24c5/`.
