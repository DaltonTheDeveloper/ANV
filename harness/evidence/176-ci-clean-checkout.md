# 176: keep root protocol logs outside the source checkout

Pulled and read required handoff/report/gate before edits; mandatory completion
contract updated first. Same branch/draft PR #2. Goal ACTIVE; full product
BLOCKED/all80 aggregate gates pending. No merge/publication/account decision.

## Actual failure and root result

Source491a7ae Linux AMD64/ARM64 jobs pass native CLI/core and root protocol steps,
then supplementary packaging refuses `clean checkout required for native
packaging`. The new root step wrote remote-root-protocol.txt into the repository.
The source-provenance check correctly rejected that untracked file. This is a
CI output-placement defect, not a reason to weaken clean-source validation.

Both original root artifact ZIPs pass official API length/SHA, one-member closed
inventory, bounded log/EOF and six required root protocol cases plus the actual
held-running-image control. They contain the mandatory root PASS marker; root
was required rather than skipped. [Original receipts/source](176-175-root-results.json)
bind the actual checkout to the same full Git tree as source491a7ae. These are
native root protocol/mock-operation/state/identity controls, not actual guarded
remote backend/VM/agent acceptance. Source175 Linux jobs remain failed overall;
the passing steps do not imply successful supplementary packaging or assembly.

## Fix and verification

Only the root log output/read/upload location changes to RUNNER_TEMP. Required
root command, cases, marker, job/operation budgets, clean-checkout guard and
packaging logic remain. No .gitignore exception, prune, forced clean or source
waiver is added. Runtime/guard/transport/security/build sources are unchanged.
The current increment reuses the bounded175 implementation review for unchanged
runtime code; no new full review or native qualification is claimed.

An isolated clean Git fixture reproduces dirty status from the original
in-checkout log; the external runner-temp log preserves both clean status and
the required marker. The changed shell stanza is syntax-checked, local edited
links/hash/diff and ordinary completion metadata are checked. Full duplicate
Go/Python suites are unnecessary for this three-line workflow path fix; fresh
native CI must demonstrate complete packaging. No local root operation is
claimed; sudo remains unavailable in this workspace.

Next: actual refreshed native/packaging results, then real packaged-CLI remote
edit/create/delete/test/exit/refusal controls on Docker and Podman. VM/no-share/
WSL2 setup, full PTY/cancellation/recovery, explicit online policy and limited
real agents, native trusted-app injection/faults, full attack matrix, final six
packages/reproducibility/review remain mandatory. Runner/accounts stay deferred.
