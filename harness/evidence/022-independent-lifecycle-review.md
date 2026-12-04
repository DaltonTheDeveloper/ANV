# Independent early review: vault lifecycle phase

Date: 2026-12-01 UTC.
Reviewer: separate delegated automated security-review agent.
Application scope: a2634d1966aa4c6c71395e3cbcf2f77d54753219.
Directory-durability follow-up: 15d136b0cf0d0ec58374f92588c27b608bb43a1c.
No production edits or repository commits were made by this reviewer.

## Outcome

No new Critical/High exploit was established in the reviewed lifecycle commands.
Ciphertext-only backup and conversion into a fresh private generation with a new
signing authority preserve the documented owner/agent boundary. This is an early,
bounded review, not final independent product approval. Full product gates remain
BLOCKED; native-core success alone cannot satisfy the broader requirements.

One Low Unix directory-durability gap identified at a2634d1 was remediated by
15d136b. Ordinary native Linux tests and actual syscall tracing verify that fix;
no physical power-loss experiment is claimed. A safe legacy-conversion
compatibility limit was also reproduced and is now explicitly documented.

## Reviewed behavior

- Backup reads only the private vault ciphertext, authenticates it with the
  supplied key before creating output, and writes a new private backup directory
  containing backup.bin only. It never copies unlock keys, signing keys,
  public-key pins or approval receipts.
- Rotate/recover require exactly two 32-byte input keys, reject same-key/no-op
  conversion, authenticate the source, and preserve exact decoded values in a
  canonical authenticated V2 document encrypted with the different new key.
- Each new private generation gets a fresh owner signing authority. The current
  CLI performs Authorize against the selected root before Use; old raw signatures
  therefore fail against the new authority, while the original authority remains
  intact and valid for its original generation.
- Input directories, original ciphertext, original signing material and raw
  dotenv input are never deleted or changed. Keeping old copies/keys usable is
  an explicit design decision, not a retroactive revocation feature.
- Public repair reconstructs only canonical inert name references. CLI keys
  remain bounded stdin input, never argv, inherited environment or output.
- Existing private destinations are refused by exclusive directory creation.
  Existing public destinations are refused by exclusive no-follow file creation.
- A public-output failure can leave an authenticated new private generation.
  This is documented and repairable with refs; no recursive rollback deletes
  owner data. It is not an all-or-nothing multi-file transaction.

Keep future trusted-application/backend paths bound to Authorize for the selected
generation; do not reuse an authority capability from another root merely because
it is still within its time limit.

## R3 — Low: new Unix directory name was not synchronized at a2634d1

At the reviewed lifecycle baseline, MkdirPrivate created and validated the
destination directory but did not fsync its parent. privateWrite synchronized the
ciphertext/authority files and their containing new directory, but did not
explicitly synchronize the parent entry naming that new directory. A successful
backup/generation could therefore lack a portable durable-name guarantee after
an abrupt failure, analogous to the earlier file-entry synchronization concern.

Severity is Low availability/durability within this scope: originals are retained,
and no guarded-agent credential exposure was established. Source analysis found
the missing operation; no power-loss failure was experimentally asserted.

Remediation at 15d136b:
- Synchronize the newly-created private directory.
- Open its containing directory and synchronize that parent before success.
- Continue refusing sync failures. Windows still makes its narrower explicitly
  documented write-through/file-flush claim, not a POSIX directory-fsync claim.

Independent verification at exact 15d136b on Linux amd64:
- Targeted securefs/vault race tests passed.
- A source-built CLI ran vault-init under strace.
- Actual successful calls were observed for both:
  fsync(FD<new-private-directory>) = 0
  fsync(FD<containing-parent-directory>) = 0

This establishes that ordinary success performs both calls on this Linux runtime.
It does not establish physical crash recovery, every filesystem's persistence
semantics, or native macOS/Windows durability. R3 is remediated within that
explicit scope.

## Legacy compatibility limit — safe refusal, not silent corruption

Legacy V1 decoding retains its exact old grammar and value bytes. However,
Generation also applies portable V2 limits. A valid historical V1 document with:
- case-distinct A and a keys, or
- more than 4096 keys,

can still be read and backed up, but conversion into a new V2 generation refuses
before destination creation. Independent controls reproduced both cases.
No value was silently renamed, dropped or changed.

15d136b documents this limitation in LIFECYCLE.md. This is an intentional
fail-closed conversion precondition, not proof that every historical input can be
rotated/restored by the V2 conversion command. Owner-reviewed resolution or an
explicit further compatibility design is required for those data sets.
The old original/backup ciphertext and its key remain usable under V1 semantics.

Minor documentation consistency: NATIVE_STORAGE.md's introductory wording still
listed rotation/backup/recovery among unfinished requirements at a2634d1, while
LIFECYCLE.md correctly describes the implementation and pending wider acceptance.
Update that summary when reconciling current docs; do not turn an implemented
phase into a full-platform completion claim.

## Actual independent verification

All fixture credentials, authorities, keys and source were synthetic. Temporary
clean shared clones pinned the application revisions; extra reviewer test files
existed only in the disposable clone. No real provider credential or project
secret was retrieved.

At a2634d1:

    go test -race -count=1 -v ./internal/vault ./cmd/anv

with additional independent lifecycle controls in the temporary clone: PASS.

Observed additional controls:
1. Wrong backup key refuses and creates no destination.
2. Actual backup directory contains exactly backup.bin; no signing/key/receipt
   material is bundled.
3. Tampered encrypted backup refuses recovery before creating its destination.
4. Legacy V1 literal trailing spaces survive actual Generation into V2 exactly.
5. Valid legacy case-fold collisions and 5000-key documents remain readable and
   back-upable, but portable conversion refuses before output.
6. Current committed tests also verify exact multiline values, different-key
   unlocking, old-key refusal, fresh authorities, old-signature refusal in new
   generations, preserved original authority and overwrite/no-op refusal.

Source-built Linux amd64 CLI control:
- Create/import/initialize a synthetic original vault.
- Place an existing owner marker at the requested new public-reference path.
- Rotate: nonzero refusal; the existing marker, original ciphertext and original
  authority remain byte-identical.
- The new private generation exists and opens with the new key.
- refs writes correct inert references to a different fresh path.
This verifies the documented inspectable partial-state recovery behavior.

At 15d136b:

    go test -race -count=1 ./internal/securefs ./internal/vault
      -run 'TestPrivateCreateAndNoFollow|TestBackupRotationRecoveryAndApprovalInvalidation|TestLifecycle'

PASS on actual Linux amd64. vault-init under strace observed new-directory and
parent-directory synchronization as described above.

## Native evidence provenance and limits

The six stored native-core records in evidence 021 were independently checked
for local report SHA256 and target/candidate/runner-field agreement with their
committed manifest. Those records apply through branch source 2452d03, before
this lifecycle code. This reviewer did not re-download their service ZIPs or
infer native lifecycle proof from those prior records.

New lifecycle native CI is pending and must be observed on all advertised native
architectures. This review executed Linux amd64 only. It does not certify WSL2,
Podman/VM guard equivalence, real Codex/Claude profiles, portable environment
injection, all installers, physical power-loss recovery or final product completion.

Further meaningful acceptance:
- Run actual new CLI lifecycle steps on all six native OS/architecture targets.
- Test private ACL/file metadata on every backup/generation output under the
  appropriate native APIs; preserve second-identity and link/reparse controls.
- Exercise source tamper/wrong keys/same keys, existing private/public outputs and
  interrupted authority/public writes without deleting originals.
- Verify future raw-original migration and trusted environment injection against
  their separate full-product security requirements.
- Keep key-loss limits explicit: ciphertext backup alone cannot recover a lost
  random key. New encryption keys do not revoke old copies or provider tokens.

## Disposition

R3's code-level synchronization gap is fixed and ordinarily verified on Linux at
15d136b. The legacy conversion limit and repairable partial-output state are
explicit and safely tested. No known unresolved Critical/High finding was
established for this bounded lifecycle phase. Final independent source/evidence
review and actual remaining platform/agent gates are still required.
No merge, publication or broader completion authorization is granted.
