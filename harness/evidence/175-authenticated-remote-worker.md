# 175: experimental authenticated finite coding worker

Pulled before edits; read AGENTS/HANDOFF/FINAL_REPORT/RELEASE_GATE and updated
mandatory contract first. Same branch/draft PR #2. Goal ACTIVE; full cross-platform
product BLOCKED/all80 aggregate gates pending. No merge/publication/runner or
account decision. This increment implements transport/dispatch, not a full VM or
online-agent product.

## Implemented path and boundary

Added remote-keygen, source-free remote-check and finite remote-work restricted
to project-work-changes; saved work plans preserve exact public arguments. Owner
stdin, legacy selection, PTY and outer key/runtime/backend overrides are refused.
The existing local signed-projection/snapshot/change-plan preflight supplies
only public files, exact candidates/image/argv. The Linux worker uses the same
native Docker or explicit Podman guard, with no host execution fallback.

Pure-Go SSH0.59 pins an explicit IP/port and Ed25519 host key and uses a dedicated
owner-private domain-tagged transport key. No SSH config/agent/forwarding/TTY/
password/ambient endpoint or environment request. The fixed command/private
configuration remain outside agents. Machine/boot/architecture/actual held
running-image/config identity and a nonce/request SHA bind the exchange. Expected
bindings are checked before state allocation; source-free capability precedes
payload and actual Work repeats guard admission. Canonical bounded frames,
real input/result EOF and normal SSH worker completion are mandatory. Any SSH
diagnostic output refuses. Guest output is bounded, encoded and untrusted.

The host resamples its profile/key after transport, after blocking output and
immediately before manual patch write. Existing final local authority/snapshot/
plan validation and PatchChanges remain. The private final hook also checks the
shared child deadline after any blocking binding sample. Ordinary nil-hook
Docker/Podman behavior keeps its previous checks. No patch is applied.

No project values/originals/vault/signer/unlock key/host repo/home/socket mounts or
inherited project environment enter the worker request or agent. Transport auth
is neither project nor agent/provider auth. No ANV account/telemetry/cloud or
credential proxy is added. Linux/VM/WSL2/backend/online completion requirements
are unchanged; named paths and trusted SSH/worker administration are owner TCB,
not hostile-server or VM/no-share attestation.

## Findings and fixed evidence

[Early review](175-remote-early-review.md) required explicit Hello/Ready/request/
EOF/result/EOF/SSHWait ordering, honest cleanup outcomes and a finite signed-only
selector. [Original implementation findings](175-remote-initial-review.md) are
retained separately from the [bounded final review](175-remote-final-review.md).

The initial named buffer embedded bytes.Buffer and promoted ReaderFrom. A
reader-only io.Copy reproduced16,777,217 captured bytes with nil error against
the16,777,216 budget. It now has a private named buffer and bounded Write only;
the independent fix replay requires ReaderFrom=false, exact16MiB success and
16MiB+1 refusal. [Original source](175-capture-bypass.go.txt) /
[output](175-capture-bypass.log) / [fixed source](175-capture-fixed.go.txt) /
[output](175-capture-fixed.log). Tests pin the16MiB contract independently.

The initial self hash reopened os.Executable's pathname and could label running
old code with replacement bytes. The worker now deliberately opens the fixed
kernel /proc/self/exe link and retains/hashes that actual image handle throughout;
machine/boot/config/image identities are resampled around the transaction.
Cancellation/owned-close joins, captured stderr publication, nonce retention and
post-output/final-publication binding gaps were also fixed. A public refusal
nonce names possible retained state, not proof of creation, cleanup or absence.
Normal cleanup may precede a lost reply; no retry/recovery/deletion grant follows.

Final21-file hashes/snapshot scope are retained. The review finds no remaining
concrete blocker within its bounded production read. It is not full/native/VM/
backend certification. Original findings and local replay limits remain visible.

## Verification and exact limits

Full local race PASS: cmd2.790s/remotework2.018s, other compiled packages cached;
vet0;72 Python controls PASS12.375s. GoVulnCheck1.2.0 reports no known vulnerabilities.
Windows AMD64/ARM64 test binaries cross-compile; they are not executed here.
[Race](175-race.txt) / [vet](175-vet.txt) / [Python](175-python.txt) /
[vulnerability scan](175-govulncheck.txt).

Frame/capture, pinned SSH, wrong client/host/ready/config/nonce/request bindings,
invalid paths/status, missing/truncated result, extra bytes/missing exit status,
SSH diagnostic/cancellation, transport-key domain and source-free check controls
execute locally. CLI tests cover closed grammar/saved intent/no stdin, key
retention/output cancellation and the final binding/context fence before patch.
These use local synthetic SSH endpoints; they do not execute an agent backend.

This workspace runs uid1000 and has no sudo (root command exit127). Root worker
protocol controls were NOT executed here. Both Linux native jobs now require an
actual root protocol marker; all six native jobs require seven transport/CLI
component groups and compiled keygen/overwrite/missing-profile refusals. Primary
and supplementary native readers require the new exact-true component flag;
missing/false/integer controls pass. Fresh native/root results are pending.
Actual guarded remote edit/create/delete/test/exit/refusal acceptance on both
backends remains pending and is the next engineering target.

## Prior native bundle result, kept separate

Source95e5f56 has all six native jobs and assembly PASS. Its actual merge checkout
5b3e869 has the same full Git tree. Six original supplementary report/binary ZIPs
pass API SHA/length, bounded closed inventory/payload/EOF and source-bound reader
checks; each keyless native app-bundle CLI flag is literal true.
[Original artifact/source index](175-174-native-bundle-results.json).

These are original reports, not independent native execution or new175 remote
qualification. Full source chunks/assembly ZIP were not replayed. The reader
used there is pinned by hash at the original source; the new reader additionally
requires175's component flag and cannot reclassify old reports as new evidence.
Native application approval/execution/credentials remain unsupported.

## Remaining product work

[Owner instructions and reproducible prerequisites](../../docs/REMOTE_WORKER.md)
cover manual worker/profile setup, exact configuration and root control command.
Next require actual source-matched root/native and guarded remote cases, then
dedicated VM/no-share/WSL2 provisioning, common setup/recovery, complete PTY and
cancellation, explicit online policy and limited real Codex/Claude/generic auth.
Portable trusted application injection/faults, full attack matrix, six final
packages/reproducibility and final independent review remain mandatory. No
Linux-only completion or full-product ETA is claimed. Runner/accounts deferred.
