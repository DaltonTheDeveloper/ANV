# 129 fixed mount predicates and source-free observation

Base: `de58edd83f98048e30407ace6f645e18f07fb6fc`, operative05fe379.
Both actual native attempts128 stop at original guest mountinfo; no21-case
project workload runs. All ordinary05fe379 native/core/build/assembly, Docker/
PTY, unit/scan, backend and publication jobs pass;129-prior-regression-jobs.json
preserves those receipts. No new downloaded candidate-byte proof is claimed.
Goal ACTIVE; release BLOCKED/all80 aggregate mandatory cells pending.

## Implementation and diagnostic scope

The existing mount parser now reports fixed predicate reasons and capture
preserves the inner error. Every admission condition remains unchanged. The
reasons cover read/framing, root/count, root/device/type/source, propagation,
required flags and tmpfs limits/owner. Untrusted metadata values are not echoed
by the production diagnostic. No mount policy is relaxed or normalized away.

One test-only root fixture uses the same workArgs and a fresh acknowledged,
transaction-labelled128MiB memory volume with the immutable image's fixed sleep.
It accepts no project, vault, key, source stream, tool input, host bind or helper
container. Native capture may be rejected; that remains a failed Work capability.
The fixture only observes metadata while holding original native descriptors.

Before/after metadata reads require original CID/image/volume/PID/birth, daemon/
namespace continuity, native whole-cgroup frozen state/member presence, original
host/guest tmpfs inode/device/mount IDs and native UID/caps/seccomp. Handles close
before acknowledged-only exact cleanup; before/after resource sets must match.
Unknown create outcomes are not retried or adopted. A diagnostic test PASS does
not attest full successful capture, source intake, export or the21-case workflow.

The fixture exclusively writes `guest-mountinfo.raw` (at most1MiB) under the
fresh owner-private evidence directory, with complete write/sync/close checks.
This is the exact guest table, including kernel-visible Docker overlay layer
paths for the fresh public synthetic image. Only selected HOST mount rows are
exported; the full host table is not exported. No environment or file contents
are read. The newly created nonsecret raw file gets0644 through its held FD so
the outer uploader can retain it if the test fails before producer finalization;
the directory stays0700 and normal finalization assigns owner0600. No existing
file or host directory is adopted or repaired.

The test's small JSON receipt binds selected rows/root flags, raw hash/size,
native IDs/device, transaction/CID/image, frozen brackets, original handle closure
and exact resource restoration. The privileged prelude requires a fifth literal
executed test PASS and that receipt/raw relationship. The producer additionally
binds the observer image to the subsequent capability image. The fixed raw file
alone is added to the existing finite publication whitelist. The image/evidence
environment inputs are accepted only by the compiled TEST binary, not production
ANV. The normal capability and full-workflow checks remain mandatory afterward.

## Review and actual local checks

Read-only early backend review recommended one real metadata observation before
any policy change. Pinned Moby28 named-volume handling does not justify assuming
an explicitly requested rprivate propagation mode; a guest propagation field is
a leading hypothesis, not an observed cause. Illustrative runc source is not
proof of the installed runtime. Actual row/predicate evidence is still pending.

Independent final review reproduced receipt gaps: strings accepted as row lists,
a guest row missing from hash-verified raw bytes, and mismatched mount ID. Fixes
require exact lists, row membership, typed IDs, derived host destination and
device/root-flag/image relationships. Original passing-corruption controls and
corrected rejection are preserved. The deliberate positive uses a guest slave
row with native_capture_pass=false: a receipt checker must not turn diagnostic
metadata into a second admission policy.

Backend review executes252 scoped old/new parser calls and focused race controls;
security review independently executes38 scoped parser comparisons plus receipt/
publication controls. Success/refusal/results remain equal in those finite sets.
No unresolved confirmed defect remains in the bounded final review. Neither
reviewer executes root Docker here or approves full-product completion.

Local Go1.27.4/LinuxAMD64/EUID1000:

```sh
make verify
go test -race ./internal/guard ./cmd/anv -run '^TestReviewedWorkspace|^TestRuntimeStateCLI' -count=1
python3 -m unittest discover -s harness -p 'test_*.py'
bash -n harness/reviewed_workspace.sh
```

PASS: full race/vet/build (guard47.977s/CLI1.468s), focused controls
(guard4.167s/CLI1.236s),23 Python tests and shell syntax. New reason/sentinel/
non-echo controls execute; the opt-in root observer is skipped locally because
its actual native root fixture is unavailable. The five Python proof groups
include eight added receipt corruptions and the blocked-row positive. Reports,
hashes, failed controls and corrected logs are bundled in129-controls.json/tar.gz.
No downloaded executable is run.

## Next actual native run

On a clean supported native runner with Docker, Go1.27.4, Python3, Git and
noninteractive operator sudo:

```sh
ANV_REVIEWED_EVIDENCE_DIR=/absolute/new-evidence-directory bash harness/reviewed_workspace.sh
```

The next two-architecture run must either produce the bounded observation and
original cleanup receipt or fail explicitly. Then the real source-free capability
and21 project cases still must pass. Choose any correction from the observed
predicate/effective protection, without dropping isolation constraints to fit an
undeclared mount. No actual new root observation or Work qualification is claimed
by this implementation commit. Native/VM/WSL2/Podman, portable injection,
dependencies/network/limited real agents, packaging and complete fault/final
review gates remain required. Branch/PR unchanged; no merge or publication.
