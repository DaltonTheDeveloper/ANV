# Scoped native publication matrix

This is a test-only extension of the b60adf6 basic probe, before any cleanup,
recovery or public Work admission. Early reviews107 cover the plan. It does not
implement the full crash/lost-reply/late-action matrix or an action barrier.

Each actual case uses a fresh transaction, original live session and the same
authenticated service. After real successful directory sync at one local event,
either return a synthetic storage error, or cancel only the operation's child
context and return normally. The outer fixture remains healthy and bounded.

| Event | New record index | Producer POSTs | Actual phase on refusal |
| --- | ---: | ---: | --- |
| exec-create-begin | 8 | 3 | running |
| exec-create-ack | 9 | 4 | running |
| exec-start-begin | 10 | 4 | running |
| exec-terminal-ack | 11 | 5 | running |
| pause-begin | 8 | 3 | running |
| pause-ack | 9 | 4 | paused |
| unpause-begin | 10 | 4 | paused |
| unpause-ack | 11 | 5 | running |

Unpause cases first complete a normal producer pause. A storage error leaves
the preceding promoted prefix plus a complete unpromoted tail and poison.
Cancellation promotes the complete new record, without poison, but must expose
no successful caller result. Both cases must fail permanently, close original
owned capabilities and refuse supported-phase probes using the live OUTER
context. Count all producer dial/nonempty write attempts as well as completed
request/header trace rows, so a partial exec-start write cannot disappear.

Exec ID authority for fixture administration must come from an independently
captured complete original201 response and its prestart inspect association,
never an unpromoted record or a later Present read. Never-started cases require
no exec-start dial/write/POST; terminal cases require original101/full finite IO
and exact terminal inspect. Fresh exact ID/CID/argv/flags/state and native phase
checks supplement those original receipts. The failed producer's execBlocked
flag is never cleared. Any missing/ambiguous receipt or changed binding retains
the profile. A separate fresh fixture administrator may then use ordinary known
receipts for teardown; this is not producer reconciliation or a barrier.

The normal backend workflow and every180s fixture/210s process cap stay unchanged.
A new dedicated aggregate workflow uses two architectures and exec/phase shards
of eight cases. Its new60-minute job cap budgets the separate finite allowances
plus existing regressions/setup/upload; it extends no individual operation.
Before each case, persist an explicitly incomplete checkpoint bound to source,
architecture, shard, exact ordered expected IDs, completed prefix and pending
case. Checkpoint failure prevents dispatch. Unrun cases/job cancellation cannot
qualify a shard. Existing forward_pending retention surrounds every new case.

Only all eight validated rows, exact success markers, original baseline checks
and exact fixture teardown can pass a shard. Corrected sourceeacea81 now passes
all eight native shards:64actual cases,21.19–46.09s each, plus unchanged baseline
and six-native checks. Evidence111–112 records source-matched artifact proof.
Initial11bbd4b partial109 and its cosmetic101 reason-phrase correction/review110
remain preserved; posthoc reading never qualified its16unrun cancellation cases.
The fresh full rerun qualifies only this scoped local-event matrix.
Full product/platform/VM/WSL2/online/package gates remain required and BLOCKED.

Portable controls, without a daemon or elevated privileges:

```sh
go test -race ./internal/guard -run '^TestPublicationMatrix' -count=1
python3 -m unittest discover -s harness -p test_publication_matrix.py
```

The committed `publication-matrix` workflow runs the actual cases. To reproduce
one shard, use a fresh disposable Ubuntu24.04 AMD64 or ARM64 VM with Go1.27.4,
passwordless administrator access and native cgroup2/freezer support. The setup
script installs/configures a dedicated synthetic fixture; use the same exact
source commit as the evidence. Set `arch` to the native architecture:

```sh
arch=amd64
sudo -n /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/python3 harness/prepare_podman_ci.py
python3 harness/podman_discovery.py "$arch" publication-exec-out --managed-service --publication-shard exec
python3 harness/podman_discovery.py "$arch" publication-phase-out --managed-service --publication-shard phase
```

Each invocation also requires all existing baseline probes. Preserve its output
and exact private profile on any failure; do not adopt generated resources by
name or rerun an unknown mutation as cleanup. A successful shard adds only its
eight scoped local-event observations to `discovery.json`; it grants no product
cleanup or release authority.
