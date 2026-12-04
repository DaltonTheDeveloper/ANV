# 135 native reviewed coding workflow and candidate-byte milestone

Verified development source: `94db03a98f1a2e7ad3f24ce4a39d74ef4136be2f`.
This is a native Linux Docker component milestone, not the full cross-platform
release candidate. All80 mandatory aggregate product cells remain pending.

## Actual usable workflow

Both native Linux AMD64 and ARM64 complete all21 reviewed-workspace cases:
legacy/signed full create/edit/delete and real Go tests; owner PTYs; subprocess
and signed live-writer freeze/resume; empty creation/all-selected deletion/noop;
ordinary command failure with validated patch; socket/FIFO/link/hardlink/parent
escape/oversize/binary/literal-reference/unapproved-delete refusals; stream and
PTY cancellation. Exact original identity/mode/mtime, terminal restoration,
complete EOF transcripts and resource sets are checked. Export remains a manual
patch; ANV never applies it to the original project.

Both source-free native preludes and capability checks pass: original held
tmpfs/process/daemon/mount/freeze custody, guest mount-EPERM, bounded synthetic
host-to-guest ingress, EXDEV/current/nil-map refusals, owned restoration and cleanup.
This retains the trusted-host boundary. One-way slave propagation admits host
ingress; export refusal cannot undo an earlier guest read of injected content.

This first complete captured two-architecture run does not explain the earlier
9f/8a pre-tool refusals. Those failed attempts remain preserved in133/134 and
unqualified. Only diagnostic propagation changed between8a and94db; no guard,
deadline, cleanup or retry rule was relaxed. A later pass is not a root-cause
diagnosis or proof of long-term reliability.

## Complete11-artifact proof

[Index](135-artifacts-index.json) pins eleven original service ZIP IDs/digests:
six native core/manual CLI/build bundles, assembly, two legacy Docker PTY bundles
and two reviewed-workspace bundles. [Proof](135-artifact-proof.json) checks:

- Actual six Windows/macOS/Linux AMD64/ARM64 core/manual CLI suites, including
  retained migration/archive/rotation/recovery/signed projection and installed
  candidate command controls. These are component tests, not complete native
  trusted-application or WSL2 qualification.
- Two clean native build outputs per target, exact pinned source archives,
  internal/service checksums and assembly/report/candidate relationships.
- 16 actual legacy Linux Docker PTY cases and42 reviewed-workspace cases whose
  separately built workload binaries equal the canonical Linux candidates.
- All16 positive reviewed patches safely reapplied by bounded system Git to
  exact fixed synthetic trees, including empty presence/all-delete/noop and
  exact created-Go bytes. Complete typed transcript/status/TTY/original/resource
  and native receipt links remain required. Partial/negative patches refuse.

No downloaded executable is run or extracted by this offline verifier. Six
paired native builds do not establish independent cross-host reproduction on
all six targets. Linux workload/candidate equality spans their separate jobs;
macOS/Windows have paired builds on their native job hosts.

The [independent review/replay](135-independent-artifact-review.md) produces the
same proof byte for byte. Seven whole-pipeline corruptions (run/source/candidate/
role/negative patch/incomplete ARM/assembled bytes with repaired checksums) refuse,
and original ZIP digests remain unchanged. A true
eleven-role positive is now present, rather than being inferred from AMD64 alone.
No raw private journal record replay or independent attestation of GitHub's host
is claimed. Signed TX/CID facts remain source-bound producer receipt links.

## Captured CI and remaining failure

| Workflow | Push run | Outcome |
| --- | --- | --- |
| Six native/core/build and assembly |46996749717|All7jobs pass|
| Reviewed native text workflow |46996749138|Both pass;42cases|
| Legacy Docker PTY |46996749161|Both pass;16cases|
| Docker/unit/source/contract/artifacts |46996749230|All ordinary jobs pass; full-product gate correctly fails|
| Publication shards |46996749281|All4pass|
| Ordinary Podman backend |46996749204|ARM64 passes; AMD64 fails|

[Final23-job snapshot](135-hosted-jobs.json) records21successes and two failures:
the incomplete full-product gate and the actual Podman AMD64 regression. Overall
CI is not green.

The Podman test's frozen leaf-alias negative does not reach its intended metadata
refusal: an earlier guard reports `changed native process/service identity`.
Its precise predicate/cause remains unknown. This is not a passing intended
negative. The source-free lifecycle reports unresolved cleanup and retains its
exact fixture rather than retrying an unknown action. Original service ZIP
135-podman-amd64-incomplete.zip and [failure summary](135-podman-failure.json)
preserve that state. Public Podman Work/recovery admission remains disabled.

## Reproduce

Download all eleven original ZIPs in135-artifacts-index.json, retaining names
github-actions-artifact-ID.zip and service bytes, then run from this branch:

```sh
python3 harness/verify_workspace_candidate.py harness/evidence/135-artifacts-index.json ZIP_DIRECTORY NEW_REPORT.json
```

The clone needs source94db and pinned27950d8 history. The report path must be new.
Expect11ZIPs, six native targets,16PTY and42reviewed cases, with full release
BLOCKED. The command records main/helper hashes. Original native ZIPs exceed the
workspace download tool's32MiB limit; the GitHub connector's scoped download
references were streamed privately, checked against API size/digest and removed.
A direct CLI storage redirect returned403; no credentials or signed URLs are
included in repository evidence.

Actual native acceptance remains runnable with the checked-in
`harness/reviewed_workspace.sh` on dedicated supported rootful Docker runners.
The current developer executor is non-root and does not substitute for those
native root controls.

## Next product work

Preserve this workflow while diagnosing the Podman identity failure and joining
existing transport/custody/journal components into a complete usable stream/PTY
Work and exact cleanup/recovery path. Continue required VM/WSL2/native equivalence,
portable trusted application injection, dependency/network policies, separately
limited real Codex/Claude/generic sessions, packages and final full-product review.
Binary patches and executable-mode enforcement remain unsupported. Runner/account
decisions stay deferred until needed. No full-product completion date is justified.
This phase updates evidence/docs only; no merge, tag, publish or force push.
