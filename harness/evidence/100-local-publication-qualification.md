# Local publication awaiting native qualification

Source baseline46cf61e produced partial native results098: ARM64 basic forward
passes twice; AMD64 deadline refusal twice. No deadline is extended and no failed
run is reclassified. The twenty-record AMD64 failure is a useful negative: a
visible terminal ACK cannot override a failed later check or deadline.

Early design reviews099 precede this implementation. Bounded backend review100
reproduced/fixed original-handle cleanup ownership and independently retested it;
the initial/fixed manifests and controls are retained. Separate security review
records the corrected exact kernel-check-name evidence gap and original-owner
delta. Their exact file hashes match current sources. These are automated scoped
reviews, not final full-product/native/security certification.

Local commands and results:

- `make verify GO=/workspace/scratch/toolchain/go/bin/go`: exit0;
  full race suite (guard43.323s), vet, build. `100-local-verify.log`.
- Targeted original-ownership/association/controller race checks: exit0,
  guard4.896s. `100-local-ownership-tests.log`.
- Contract/source-archive tests, prior9 validator regressions and two new
  synthetic positives/30 negatives: exit0. `100-local-harness-checks.log`.
- `python3 harness/completion.py --require-complete`: expected exit1,
  all80 mandatory product cells pending; optimized-Python validators refuse.

Replay the portable synthetic evidence checks from a clean checkout:

```sh
python3 harness/evidence/096-validator-regressions.py
python3 harness/evidence/100-publication-validator-regressions.py
go test -race ./internal/guard -run 'TestPodmanLivePublication|TestJournaledPodman'
make verify
```

Fresh native acceptance is the existing `backend-discovery.yml` workflow on this
branch (actual clean hosted Ubuntu24.04 amd64+arm64, Go1.27.4, prepared rootful
Podman4.9.3/effective freezer/native proc+cgroup2 and protected dedicated service).
The `native.yml` workflow runs all six native core targets. A branch push triggers
both push and PR runs; their exact source and resulting artifacts must be checked.
Equivalent dedicated native backend invocation is:

```sh
python3 harness/podman_discovery.py amd64 backend-out
python3 harness/podman_discovery.py amd64 backend-managed-out --managed-service
# Use arm64 on an actual ARM64 host. Outputs must not already exist.
```

The driver invokes separate basic, sync-before-exec and phase-during-ack probes
with unchanged180s test/210s process caps and explicit profile/image/TX selection.
It requires exact raw chains, paired request traces, durability order, statuses,
specific native check names, result/next-IO refusal and distinct normal-receipt
administrator teardown. Failure keeps the dedicated profile and never adopts
unknown resources by name. Two scoped faults cannot supply the full publication,
crash/lost-reply/late-exec matrix or native action barrier/recovery admission.

No public Podman Work, deletion or completion is enabled. Full platform/VM/WSL2,
portable trusted application, PTY/full reviewed text/dependencies/network, limited
real online agents and packages remain required. Goal ACTIVE; release BLOCKED;
existing branch and draft PR2 retained; no merge or publication.
