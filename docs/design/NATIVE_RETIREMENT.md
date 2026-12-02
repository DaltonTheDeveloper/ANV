# Internal native retirement snapshots

At source `153258c`, this read-only component passes native Linux amd64/arm64
qualification twice. It adds no public command, journal event,
provider mutation, recovery or Work admission. Full release completion is BLOCKED.
Read the [provider gates](PODMAN_V2_PROVIDER_GATES.md) and independent review080
before joining it to any action. A snapshot does not establish a no-further-action
barrier, deletion authority, global descriptor closure or memory erasure.

`captureRetirement` requires independently owned exact lifecycle state and its
original strictly measured live kernel session. It brackets capture with fresh
service/boot/profile binding and live custody. The bounded canonical locator binds
that binding, full CID, init PID/start ticks and canonical cgroup path to the
cgroup2 full-root device/inode/mode/owner, required native mount ID, and each
root-owned nonwritable ancestry/leaf identity. Capture matches the leaf against
the retained live cgroup handle. It closes its own metadata descriptors. No data,
candidate, archive, source, auth or project-secret handle enters the locator.

`observeRetirement` takes the independently selected authenticated API, checks
the same native mapping/binding before and after, and performs no container API
request. Serialized metadata never selects an endpoint or profile. It opens only
the bounded recorded ancestry with no symlink/magic-link/mount crossing and checks
held and fresh names. Only final-leaf ENOENT under unchanged present ancestry can
mean `absent`. Replaced/missing ancestors, replaced leaf/root/mount, malformed or
unreadable metadata and changed binding are errors (Unknown).

The known numeric init PID is checked through a full native proc mapping without
hidepid concealment. Bounded `stat` compares start ticks; reused PID or original
zombie/dead state means the original init retired. No additional metadata from a
reused process is read, and no signal or unrelated PID/cgroup scan is performed.
The cgroup must be a domain: recursive `cgroup.events populated=0`, with empty
direct `cgroup.procs`, is an empty snapshot. Direct membership alone is insufficient.
Two consistent bracketing observations produce `populated`, `empty` or `absent`
plus init retirement. `retired_snapshot=true` requires both init retirement and
whole-domain emptiness/absence. The observations remain sequential snapshots.

The locator is metadata, without cryptographic provenance or antirollback. Only a
future reviewed caller may consume a locator durably bound to its independently
validated exact known-CID history. Parsing arbitrary metadata does not attest that
it was captured. Legacy V2 start ACK stores parent custody only and remains
permanently ineligible for native proof. The distinct `start-ack-native` metadata
extension can store the original locator with Parent; see
[the format](PODMAN_V2_FORMAT.md). It does not attest provider ordering or supply
an action barrier, and never upgrades or recaptures an old history's proof.

Local checks:

```sh
go test -race ./internal/guard -run '^TestRetirement' -count=1 -v
make verify
```

Canonical/bounds/proc-visibility/event tests must execute in all six native core
jobs. Linux additionally checks only its own known child process and temporary
no-follow/replacement controls. These do not qualify the backend.

Actual privileged native Linux amd64/arm64 checks run in the existing disposable
managed fixture (`harness/podman_discovery.py ARCH OUTPUT --managed-service`),
with the exact supported tools/policy from `harness/prepare_podman_ci.py`. They
capture the real container's locator, refuse a live retirement claim and changed
binding/native identities, close all controller data handles, then observe
retirement after the existing error-free normally acknowledged DELETE.

An explicitly separate synthetic native cgroup tree checks direct-empty but
descendant-populated refusal, joined test-child retirement/empty-domain and exact
leaf absence, replaced leaf, and missing/replaced ancestry. Only exclusive generated
control directories and the fixture's own clean-env UID/GID65534 sleep are changed;
it never moves the actual container or a foreign process. This synthetic tree is
not a captured container locator or a provider acceptance result. Neither fixture
qualifies late actions, lost/error DELETE, locator publication, durable recovery,
volume completion, VM/WSL2/PTY/network/auth/online or full-product support.

Bounded independent review and its exact scope are preserved in
[core review081](../../harness/evidence/081-independent-retirement-core-review.md)
and [fixture review081](../../harness/evidence/081-independent-retirement-fixture-review.md).
[First failed attempts082](../../harness/evidence/082-first-retirement-binding-failure.json)
remain failed. [Hosted results083](../../harness/evidence/083-native-retirement-hosted.json)
and [artifact replay084](../../harness/evidence/084-verification.md) qualify this
component, without satisfying the remaining provider/action-barrier contracts.
