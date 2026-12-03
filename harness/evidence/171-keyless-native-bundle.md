# 171: keyless native application bundle preparation

2026-12-03. Same `feat/anv-v0.1-verification`, draft PR #2. Pulled before edits;
required handoff/report/gate/AGENTS read and mandatory completion contract updated
first. Goal ACTIVE; full product BLOCKED/all80 aggregate gates pending. No merge,
publication, account or runner decision.

## Implemented and unsupported scope

Added owner `app-stage PRIVATE_NATIVE_BINARY NEW_PRIVATE_BUNDLE` and
`app-check PRIVATE_BUNDLE EXPECTED_DIGEST`. They copy/check one selected binary
and a canonical manifest, preserving the source. The source file and containing
directory must be private. The destination is new, private, read-only and limited
to two entries. Held/native identities, bytes, manifest, inventory, modes/ACLs and
attributes are checked. Maximum binary size128MiB; only the current CLI build
target and the closed initial dependency profile are accepted.

The CLI reads no stdin/key, accepts no runtime/profile/work-plan/extra-program
route, checks errors/short output/cancellation, and explicitly reports execution
and credential delivery unsupported. Failed outputs are retained, not recursively
removed or repaired. These are sampled owner preparation checks, not owner
approval, an executable reservation, semantic code review or protection from a
hostile owner/admin. [Usage and exact limits](../../docs/NATIVE_APPLICATIONS.md).

No native approval, process launch, environment injection or new agent/backend
admission was added. Existing guard, vault, securefs, work-plan authority and
secret-delivery paths are unchanged. Native trusted application execution still
requires the separate generation-bound signed protocol, complete code-loading
closure, explicit policies and real OS lifecycle enforcement. In particular,
Windows needs atomic job containment at creation before secrets are enabled;
the create-before-assign crash gap is not supplied or waived here.

## Early review findings and fixes

The [early implementation review](171-backend-early.md) preserved two concrete
acceptance reproductions at the original13-source snapshot:

* Medium: Go1.27.4 `debug/pe.File.ImportedLibraries` is a TODO stub returning
  nil,nil. The intended Windows DLL loop therefore accepted unreviewed imports.
  It is replaced with explicit bounded raw section/descriptor/name/thunk parsing,
  allowed-system-DLL checks, terminal/mapping/overlap checks and ordinal controls.
  Actual compiler-produced PE fixtures for both machine types and allowed versus
  unreviewed DLL counterparts pass. These are parser fixtures, not PE execution.
* Low: manifest attributes were not tested although executable attributes were.
  Both Open/current now check manifest attributes. Source, executable and manifest
  xattr/quarantine/ADS tests preserve the original attribute and refuse the bundle.

The [final23-source review](171-backend-review.md) finds no remaining concrete
defect. Its isolated race checks pass (nativeapp3.555s/cmd1.766s); both mutations
(bypassed PE checks and ignored manifest attributes) are detected. Its actual
manifest-xattr refusal and restored positive, valid allowed/unreviewed PE pairs,
primary assembly and exact-True supplemental flag controls pass. A
[two-prose addendum](171-backend-docs-addendum.md) finds no scope drift. The [Windows owner-SID follow-up](171-backend-owner-sid-followup.md)
adds explicit ownership of the new copied fixture/input, matching securefs.Private;
the other22 source hashes and README are unchanged. Original review hashes are
retained, with current harness/guide hashes in the follow-up.

The separate [early native-app security design review](171-security-native-app-early.md)
requires full code-loading and Windows crash/lifecycle controls before enabling
secrets. It performed no implementation tests or native operations and is not
certification of a future secret launcher. Original source reports, hashes,
reproductions, fix/mutation logs and the initial control attempt are retained;
code in control ZIPs has inert .txt suffixes. [Artifact index](171-review-artifacts.json).

## Actual local checks and hosted wiring

* Full `go test -race ./...` using Go1.27.4: PASS, cmd3.115s/nativeapp4.281s;
  unchanged guard/other packages cached.
* `go vet ./...`: exit0.
* All72 Python tests: initial PASS13.081s; final PASS10.476s after the
  Windows fixture/recipe correction, including typed flag/source/assembly controls. Earlier focused native bundle/CLI and image parser controls pass.
* Ordinary completion: exit0/all80 incomplete; require-complete: expected exit1.
  `git diff --check` and updated entry links pass. Exact23 source,2 prose and
  unchanged reference/control hashes were checked against original reports.

All six existing native jobs now require the new Go groups and actual packaged
CLI copy/check controls before project/key/vault creation: exact native candidate
bytes, canonical manifest/digest and two entries, overwrite/wrong-digest/tamper
refusals, restored positive and original retention. Windows fixture input DACLs
are explicitly protected. Existing jobs, previous cases, budgets and final gates
remain. The primary assembly and supplementary reader require the new exact-True
proof flag; missing/False/integer1 cannot substitute. Fresh actual acceptance is
pending. Cross-build parser fixtures and local Linux tests cannot replace it.

## Prior capability result at exact source

Prior product `fd98cc89b3af1d0d51a2b7c63a4c505561e30eb0` CI is FINAL at
21:22:38UTC:70success/1failure across71jobs. Only the mandatory unfinished-product
job fails. [API job snapshot](171-170-jobs.json). This is job status, not replay of
every payload or complete backend/product qualification.

Both original native Linux AMD64/ARM64 legacy Work ZIPs pass API digest/size,
closed five-member inventory/real EOF, actual source/full Git tree and strict
35-record source-free owner capability validation. The fifth member is the
producer's documented `profile-input.json`; it is retained with the original
archive, not an added runtime grant. Complete Go observation/log hash association,
three CLI commands, fixed inputs/outputs and original completed journal check.
Four normal project cases per architecture are reported. [Proof index](171-170-capability-results.json)
and [inspection script](171-cap-inspection-script.py.txt).

Actual checkout `368d7781b1273de78e47f49812330df2ef7b44cc` has the same full tree
as that prior product source. The capability readers are byte-identical to that
source. No independent native execution, new171 qualification, current full-backend
qualification or historical failure cause is inferred. Other candidate/full-source/
assembly archives were not reread. Source168's original failed two-minute attempt
remains retained separately; passing refreshed results do not diagnose its stage.

Native application approval/execution/credentials, common desktop VM/WSL2 backend
admission/recovery, full cancellation, explicit online policies and separately
limited real agents, native faults, full attack matrix, final packages/repro and
final independent review remain required. Runner/account choices stay deferred.

Actual local Linux AMD64 development-CLI flow also passes copy/check, wrong digest,
overwrite/tamper refusal, restored positive and source retention while the empty
owner-stdin writer remains open through real process/output EOF. It uses a dirty
checkout development build, not an assembled native candidate, and never launches
the bundle application or creates a vault/key/authority.
[Original commands and hashes](171-local-development-cli.json).

Reproduce the scoped prior-source receipt inspection from this repository:

```sh
git fetch origin 368d7781b1273de78e47f49812330df2ef7b44cc
python3 harness/evidence/171-cap-inspection-script.py.txt
```

The script is read-only and refuses changed capability readers. Fresh native
bundle acceptance uses the existing clean-checkout driver with matching native
Go/SDK/Git Bash/patch prerequisites described in the native guides, for example
`python3 harness/native_core.py linux/amd64 /new/external/output-directory`.
Run the actual corresponding native target for each of linux/darwin/windows
amd64/arm64; changing the target string or cross-building is not native proof.
