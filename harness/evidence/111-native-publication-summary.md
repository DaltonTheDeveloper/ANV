# Scoped publication matrix: native acceptance

Tested source: eacea810daa22279080272da972ed2e8a15bf15e.
PR merge source: 9909c424a9fd285c613064507a9b178c77ae48b1.
Both full Git trees: 29182d74943771544c9a392fdabfb2e02dbefaa1.

All eight actual rootful Linux publication shards pass: AMD64/ARM64 by
exec/phase, on both push and PR events. Each shard contains eight fresh cases.
Together they execute 64 cases: every exec-create/start/terminal and
pause/unpause begin/ACK event with both a storage error after real directory
sync and cancellation of only the operation child context. Case durations are
21.19–46.09 seconds, within unchanged 180-second fixture/210-second process caps.
The existing normal backend workflow stays at 15 minutes. The new aggregate
matrix workflow has a separate 60-minute budget.

Every case withholds usable success/output/export, closes original capabilities,
permanently refuses further producer work and immutable legacy cleanup under a
healthy outer context, and records no subsequent traced producer IO. Dial and
attempted/returned-write counts supplement complete HTTP trace rows. Original
exec-create receipts and full finite nonempty stdout/stderr with genuine EOF
are required where applicable. Fresh exact execution/native checks support a
separate known-receipt fixture administrator. The failed producer's execBlocked
flag is never cleared. Checkpoints remain explicitly incomplete progress even
after eight successful cases; they never grant cleanup authority.

All twelve native core/build jobs, both candidate assemblies, four normal native
backend jobs, Docker isolation, source/contract and pinned Linux/macOS
unit/vulnerability checks pass. Only the two full-product jobs fail, each for
80 unfinished requirements. Exact run/job metadata is in 111-hosted-runs.json.
The original normal baseline remains required in every new shard.

Evidence 107–108 preserves early and implementation reviews, findings and fixes.
The initial 11bbd4b attempt remains partial in 109: its four exec shards stopped
at a cosmetic HTTP reason mismatch, leaving 16 cancellation cases unrun. Review
110 covers the parser correction. This fresh corrected run executes those cases;
posthoc reading never replaced them. No product runtime change was needed.

Artifact proof and offline replay 112 verify all 20 ZIP digests, exact Git source
archives, six native clean-build pairs and byte equality across independent
push/PR candidates. All six runtime binaries also equal the prior b60adf6 bytes.
No downloaded executable is run. Reports use deterministic gzip, with raw and
stored digests recorded, to preserve exact artifact bytes compactly.

This qualifies the scoped local publication matrix. Full custody/context/crash,
lost-reply/late-action faults, no-further-action/native quiescence barriers,
provider cleanup/recovery, public Podman Work and broader native/VM/WSL2/online
product scope remain unqualified. All 80 product requirements remain pending;
the goal stays active and release BLOCKED. No merge or publication is authorized.
