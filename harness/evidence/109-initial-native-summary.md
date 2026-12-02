# Initial publication attempt: partial

Source11bbd4be6877bdd6d072a9ea3286cc14ae332201. All eight initial workflow runs
finished. Twelve native core/build jobs, both assemblies, four normal backend
jobs, Docker/source/contract and Linux/macOS unit/vulnerability checks pass.
The two full-product jobs fail for80 unfinished requirements, as required.

All four publication phase shards pass eight cases each. All four exec shards
stop after Go passes directory-error:exec-terminal-ack: the new Python reader
requires `HTTP/1.1 101 Switching Protocols`, but actual Libpod emits
`HTTP/1.1 101 UPGRADED`. Replay isolates the cosmetic reason phrase as the sole
rejection. The driver retains the profile, leaves its matrix capability unset
and does not run another case. There is no inferred product failure or partial
qualification of an exec shard.

There were48 executed matrix commands,44 rows accepted by the original reader,
four terminal rows rejected and16 unrun exec cancellation cases. Corrected
posthoc reading cannot qualify those missing cases. The full scoped matrix,
broader fault/barrier/recovery/Work and full product remain unqualified.

109-initial-native-results.json records all runs,20 downloaded ZIP digests,
six push native report checks and repeated-build binary parity with b60adf6,
both assemblies' six-binary parity, original report/checkpoint paths and counts.
Reports/checkpoints use deterministic gzip to preserve exact downloaded bytes
without duplicating megabytes of trace text; both stored and uncompressed hashes
are recorded. Raw failure/full-product job logs are preserved separately.

Replay the original refusal and incomplete checkpoints without a daemon/network:

```sh
python3 harness/evidence/109-verify-initial.py
```

To also verify downloaded ZIP digests, put the20 artifact IDs recorded in the
index into one directory as github-actions-artifact-ID.zip, then pass that
directory as the script's only argument. This initial integrity check does not
claim exact source-archive/native full-product or complete matrix qualification.
Review110 covers the reason fix and requires a fresh full native run.
