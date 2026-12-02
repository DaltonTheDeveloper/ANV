# Reproduce the V2 metadata checkpoint

Application/harness source:d7cf2806c6e4eefcc38bd13154273a5f46bc08a2.
PR merge source:cb6d81fdfb066459ab76b63997169980bd679f20. Both have complete
Git tree1bf15d70545ec198d2936705f414f78dda2186dc. These are development
candidates and bounded metadata-component evidence; all80 full gates stay pending.

Download the12 artifacts in079-v2-storage-artifacts.json through authenticated
GitHub download tools/API, named github-actions-artifact-ID.zip in one directory.
Replay uses no network and executes no downloaded binary:

```sh
python3 harness/evidence/079-verify-artifacts.py /path/to/zips
python3 harness/completion.py
python3 harness/completion.py --require-complete # expected refusal:80pending
```

Replay verifies ZIP digests/paths/bounds, internal checksums, exact Git source
blobs/modes and source markers, six uncached native reports/required PASS tests,
two clean build pairs per target and cross-run binary equality. Saved native
reports must match ZIP bytes exactly; saved four native Linux backend bundles
must match ZIP structures. The temporary source view is a local clone pinned to
the historical commit, so later documentation commits cannot silently substitute
source. Additional local Linux native-core/two-empty-cache builds passed and their
bytes match CI. This does not attest another native platform.

Native storage tests cover canonical fields/native file custody, candidate and
unknown-allocation barriers, cleanup-only loads, common V1/V2 reservation races,
publication and whole-prefix revalidation faults, private process-death lease
release, root/marker/lease/record replacement, explicit tail limits, record/root
capacity and reserved cleanup slots. ACK/absence/done facts in these tests are
synthetic model inputs. They do not prove actual provider operations or recovery.

Each actual managed Linux fixture requires12 aggregate checks and14 terminal
exec results, original edit/test/subprocess/manual-patch/original-retention and
link/hardlink refusals, retained native custody, five same-process kernel snapshots,
actual unmount and exact source-free cleanup. Its separate V2 metadata transaction
creates only an intent, proves actual current service/native epoch binding and
eight lease/version/changed-binding/cleanup-only facts, and emits no resource-start
record/provider request. It is not journaled provider-ordering acceptance.

Both Windows native reports separately record the competing empty-lease read's
ERROR_LOCK_VIOLATION while metadata-only size/identity checks pass. The live-root
rename control records unchanged custody, OS refusal and positive same-owner
rename after closing handles. Every target executes genuine byte-identical
copied-root/native-ID refusal. The script checks these saved diagnostic lines
against the original uncached native test output.

First6fa7850 Windows constructor failures andbe812b5 root-fixture failures remain
failed in077. Original generic errors did not retain the exact OS operation; the
later native controlled probes establish the incompatible assumptions and passing
contracts. Review075 preserves its exact isolated source/fault tests and native
scope limits;078 records actual later native/Docker/service results.

Fresh actual Linux binding/intent fixture prerequisites are unchanged: disposable
native Ubuntu24.04 amd64/arm64, Podman4.9.3, crun, cgroup-v2/freezer, Go1.27.4,
Python3 and explicit test-administrator sudo. Read docs/design/PODMAN_SERVICE.md
for exact trusted dependency prerequisites and CI-only preparation. Use a new path:

```sh
python3 harness/podman_discovery.py amd64 /tmp/anv-v2-metadata-report --managed-service
```

Match architecture to the actual host. Run outside agents with synthetic data
only. Unknown outcomes retain the fixture; never delete markers/sockets or
blindly retry. The075 reviewer-only .go.txt control can be copied into an isolated
exact-source guard package using the commands in that report. Its failed-Sync/
unavailable-poison scenario is owner-only synthetic fault injection, not a product
repair procedure or power-loss experiment.

Provider journal ordering, exact native quiescence/recovery and common Work are
unimplemented. First-custody/VM/WSL2/PTY/network/real-auth and every remaining full
platform/package/review gate stay mandatory. API absence alone is not proof of
process or detached-mount quiescence; no cleanup guarantee follows from this
metadata proof. The full goal remains ACTIVE and release BLOCKED.
