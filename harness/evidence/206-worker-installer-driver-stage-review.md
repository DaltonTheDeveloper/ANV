# Independent installer failure-stage observation addendum

Verdict: no scoped blocker in frozen driver2 manifest8b8c80ce. Both final source hashes matched. The supplied patch was reversed with zero fuzz against temporary copies and reproduced both original reviewed4a995f86 source hashes exactly, so this addendum covers only the stated diagnostic delta and its focused controls.

Only a failed product-installer command may gain installer_stage. A closed stage is returned only for exact integer exit1, byte-empty stdout, and whole stderr byte equality to the product's one fixed refusal template including its final LF. No raw search, substring decoding, privileged product import, partial/extra-line acceptance or message interpolation occurs. All other completed, launch-unknown and deadline outcomes yield no new authority and an unavailable stage when applicable. The copied closed enum exactly matches current product STAGES by independent AST literal comparison.

The original fatal exit/stderr predicate, private capture bytes and hashes, command ordering, budgets, role/ownership, source/install bindings, success publication and retained-state/no-authority fields are unchanged. A known stage is only the product's sampled refusal position, not its predicate cause, proof of cleanup or a completed installation. The original failed entry remains refused even when its stage is known.

Independent focused command ran only the new exact/partial/extra/canary stage-control and changed unknown/missing-step control: `PYTHONPATH=harness python3 -m unittest harness.test_worker_installer_acceptance.WorkerInstallerAcceptanceTests.test_installer_failure_stage_requires_complete_fixed_bytes_and_preserves_refusal harness.test_worker_installer_acceptance.WorkerInstallerAcceptanceTests.test_unknown_command_and_missing_steps_cannot_publish_pass` passed2 in0.016s. The controls check all known stages, nonmatching code/bool/stdout, partial/full/extra/private stderr, actual failed public receipt privacy, unchanged private capture/hash and fatal/no-PASS behavior. The previous6 driver controls, installer product3 and workflow reviews were not replayed.

No root/native/systemd/backend/provider/model operations or repository source edits occurred. Native install remains pending; this is a failure-observation addendum only. Existing live-driver review40d389fa and product lifecycle/input reviews retain their separate scope.

Final manifest: `/workspace/scratch/anv-worker-installer-stage-delta-7hx4ojaw/source-hashes.json`
Manifest SHA256: `8b8c80ce7461abbbd337c9ade07315da4732ead797836eaf0881acc237d3b80d`
