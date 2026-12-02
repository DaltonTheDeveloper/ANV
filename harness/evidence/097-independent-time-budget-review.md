# Shared-budget and split-retention review

Read-only review at source `4b7e98373ae8a8a01d6747139ef9a60e6526957e` plus the current three-file test/harness patch. Production files listed below match4b7e983 exactly. No provider, daemon, network, privilege, credential, shared edit or optimization was used. This is static/diagnostic evidence, not native forward-order qualification.

| Original job | Fatal stage | Go elapsed |
| --- | --- | --- |
|143406277439|unpause/original lifetime|180.00s|
|143406278035|finite command0, guard refused|180.03s|
|143406312969|finite command1, guard refused|180.00s|
|143406313375|selected frozen export, guard refused|180.01s|

All four original logs show the earlier lifecycle's18 checks true and14 terminal commands before the added forward helper fails. At4b7e983 both workflows share one180-second context starting before the first workflow. The same elapsed boundary with different late failure stages is strongly consistent with cumulative budget exhaustion. **It is not a confirmed root cause:** original messages lack ctx.Err/exact failed-invariant diagnostics, phase timings, CPU profile or goroutine dump. A context-cancelled IO stall or other failure remains possible. These four attempts stay failed.

Static call overhead is substantial. With both resources acknowledged and an original live session, g.current replays the journal, creates a full binding, performs volume and container exists/inspect/exists with separate binding brackets, then checks held custody. On the ordinary successful single-dial path this is about35 a.current/service.validate passes per healthy g.current. Each validate reopens and fully reads/hashes all four pinned tool files (individually bounded to128MiB), checks protected configuration and root/role metadata; a.current additionally checks the active lease/profile and peer/socket. This is not only a cached name/mtime check. g.native repeats current around full session.check/kernel measurement; publish repeats it around durable writes/replay. Exec's four gates multiply those costs. This is a static call count, not measured time attribution or evidence that hashing dominates.

No controller mutex re-entry or trace lock-order cycle was found in the inspected graph: operation methods acquire g.mu; current/native/publish do not acquire it again; close cancels before waiting. Full file reads, native filesystem operations, fsync and daemon IO can still block or cost time, and ordinary synchronous filesystem calls are not forcibly context-interrupted. Stream cancellation can terminate IO stalls at the parent boundary. No claim that all deadlocks or daemon races are ruled out is justified. Keep the checks unchanged and rerun the independently bounded fixture first; splitting does not guarantee it will finish within180s.

The test-only split now uses separate binary invocations for the original lifecycle and TestPodmanJournaledForward, each with a fresh180-second context and the same210-second driver cap. Product/request/stream deadlines are unchanged. Both result/capability validations must pass. The harness additionally records each successful fixture's Go elapsed time. Failure diagnostics add the context-deadline boolean plus only the known published in-memory prefix and bounded trace, labelled incomplete/no provider-order or cleanup authority. That does not prove which invariant caused an older generic error, preserve every unknown partial tail, or qualify crash recovery. Actual split results and any further timing evidence remain required.

## Retention finding and verified fix

The initial uncommitted split invoked forward after clearing lifecycle_pending/old tracked resources. A failed or unknown forward mutation could then leave cleanup_ok=true and allow profile removal while its derived resources were untracked. This newly introduced test-harness regression was caught before publication. It did **not** describe original4b7e983: embedded failure still had lifecycle_pending=true, so no claim that those four original profiles were erased is made.

Final forward_pending is set immediately before invocation and cleared only after the distinct validated result, administrator_exact_teardown fact and success capability. finally makes cleanup_ok=false with an explicit retain diagnostic; forward names are not adopted for fallback cleanup. On reachable forward failures service was already assigned and never reset toNone, so the established-service removal branch preserves that false flag. A separate serviceNone branch could previously overwrite a false decision with rm success. That combination is unreachable for forward_pending in current flow, but changing its else to `elif cleanup_ok` makes retention monotonic there too; it is latent-path hardening, not a demonstrated current bypass.

An AST extraction of the actual finalizer run solely with in-memory fake services/commands/output confirms pending forward failure keeps cleanup_ok, exact_fixture_cleanup and qualification_pass false and invokes no rm/rmtree for running, exited and None services. The None case records only a fake read-only active-marker probe. No real command, provider or filesystem mutation is executed by that control. Final harness AST parsing passes. No full product/native test rerun was performed by this reviewer for this timing/retention assessment.

## Exact current hashes (SHA-256)

```text
2bda61a692b3131174364a7b8a9ca70e5c25057669f8bbda61cd95caab9bfa04  internal/guard/podman_operations_acceptance_test.go
007d32f4e12b3011464d80c0e258fca3b5e1171621beeff0d6027c9ae532883f  internal/guard/podman_provider_acceptance_test.go
7ec77af74b8d65d8ba66e1320625f64016787f70869b1d78bdb181d58c50d762  harness/podman_discovery.py
c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c  internal/guard/podman_provider.go
acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b  internal/guard/podman_api.go
ce351581741a1d8ae434b04f6e2894308240dbb3a371bf2da0c89122d0e24f30  internal/guard/podman_api_linux.go
25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b  internal/guard/podman_service.go
e5f1c47ccc9346d0996fc00dd1b5d3582bdd88e8c3d88c2c4cbfc012393b34ac  internal/guard/podman_observation.go
fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa  internal/guard/podman_journal_binding.go
72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5  internal/guard/kernel_session.go
aae3a97ae1bdfb93575c510f179dd7113dc8cdb217acc7f8a8c1d44a5a4533c1  internal/guard/kernel.go
```

Preserved original logs, summary and memory-only control:

```text
26f5cf3afa812d89953bb77b29c7cff8fdab8574cb9646c7dd15cee9b11d4082  /workspace/scratch/anv-forward-initial-fail-143406277439.log
3117a86c26a345f10ea634a1a1b74139e787377420bfc209b90b75778e581f5f  /workspace/scratch/anv-forward-initial-fail-143406278035.log
47b1a16150d7623ef08f12c08581373fe44a1a4890fc77260fac64bd6a10d037  /workspace/scratch/anv-forward-initial-fail-143406312969.log
867e76ccf7f4d30f09eb84871ae8a79dca0bd51dc4700983e960a5f74dd87b10  /workspace/scratch/anv-forward-initial-fail-143406313375.log
f5d26babb3bc9d6005bc5afed574031e172d5041d2c958bb6ff43485537c4442  /workspace/scratch/anv-forward-time-budget-log-summary.json
04be4dc017604abf6b4d90e91ff016daa15ed76b1d4b100879a5fcdb6555b582  /workspace/scratch/anv-forward-split-retention-control.py
97c9abb16a65c93cee45605f7f81fff681245200b0c742bdaae98123f855e86d  /workspace/scratch/anv-forward-split-retention-control.log
```

Manifest: `/workspace/scratch/anv-forward-time-budget-review-hashes.json`. No checks were weakened. Independent native rerun remains pending; no new provider/barrier/recovery/Work/full-product qualification is added.
