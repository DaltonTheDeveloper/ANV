# Typed controlled Podman operations: local checkpoint

Baseline af8cf863d0b2e1dc4ed5839b0eeb63e97aa54800. Early independent design
review057 is separate from implementation review and actual native proof.

The new internal lifecycle constructs a fixed source-free /bin/sleep3600 workspace
on an independently selected immutable native image and a new labelled bounded
tmpfs. Every actual HTTP operation uses a.dial's same authenticated Unix connection
and pre/post service binding. Fixed routes/statuses, bounded JSON/headers/bodies,
no redirects/proxy/TCP/ambient endpoint, no mutation retry, explicit unknown
outcomes and exact ownership/removal are required. Full native pre-start policy
has a separate /work HOME/TMPDIR/sleep variant; original / discovery stays exact.
No public command, runtimeClient, Work, Trusted, recovery, source or auth intake.

The managed synthetic native fixture reserves its exact independent names before
mutation and requires actual create/inspect/start/freeze/unfreeze/removal, same
kernel PID/birth/cgroup through five snapshots, changed expected resource refusal,
collision refusal, exact API absence and independent CLI absence. A failed or
ambiguous attempt always retains the profile and fails overall qualification;
late commits cannot be settled from a premature404. Actual results are pending.

Local Go1.27.4 commands passed:

```sh
make verify
python3 harness/test_completion.py
python3 -m py_compile harness/podman_discovery.py harness/native_core.py
git diff --check
```

058-operations-local-verify.log records race/vet/build plus the unchanged full
contract reporting80pending. 058-operations-integrity.log records9tests passing.
In-memory HTTP wire tests exercise exact paths, one connection/no replay,
redirect/wrong-status/duplicate/trailing/oversize/truncated/header failures,
pre/postidentity, strict404 and cancellation followed by an observed late commit.
The actual native test skips without its explicit disposable managed fixture.
No local daemon/privileged/VM/online proof is claimed. Existing Docker V1 code is
unchanged; its real regressions and six-native actual protocol tests must rerun.
All80full-product cells remain pending; release BLOCKED and goal ACTIVE.

Bounded independent implementation review059 is now complete. It verified the
explicit Libpod volumes=false/depend=false/ignore=false deletion correction and
bounded candidate receipt preservation without action authority; its exact six-file
manifest matches this source. Actual native lifecycle and production integration
remain pending. The manager retains unresolved creates; no private durable V2
journal or owner recovery command is enabled yet.

Actual first626attempt is now recorded in060: source-free creation/ownership
controls and five same-process snapshots pass both architectures, but removal
is unresolved and fixture qualification/cleanup fail. Default StopTimeout10 and
client header3 expose a source-level budget mismatch; the exact HTTP error was
not retained. A separately reviewed exact-CID force-removal timeout0 is now
implemented. New native proof remains mandatory; the old failed runs stay failed.
