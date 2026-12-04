# Encrypted backup, key rotation and recovery

These owner commands execute outside agents. Keys enter only through bounded
stdin streams, never argv/environment/output. All destinations are new private
directories/files; existing input, ciphertext and signing authorities are retained.

- `anv backup PRIVATE NEW_BACKUP_DIR` takes the current 32-byte key. It validates
  authentication before creating anything, then copies only encrypted vault data
  into private backup.bin. No unlock/signing key or approval is included.
- `anv rotate PRIVATE NEW_PRIVATE NEW_PUBLIC_ANV` takes exactly 64 bytes: current
  key followed by a different new 32-byte random key. It preserves exact values,
  creates a new encrypted V2 generation and fresh signing authority, and writes
  inert refs. It does not alter existing generations or revoke a provider token.
- `anv recover BACKUP_DIR NEW_PRIVATE NEW_PUBLIC_ANV` takes backup key plus a
  different new key. It authenticates the encrypted backup and creates a fresh
  generation/authority. Old approvals cannot authorize the recovered generation.
- `anv refs PRIVATE NEW_PUBLIC_ANV` takes its 32-byte key and recreates only inert
  names after an interrupted public-file write. It never exports secret values.

Keep backups and their keys separately under owner control. Recovery requires an
intact encrypted backup and its correct key; ANV cannot recover a lost random key.
Old copies/keys remain usable with old generations. Switching applications to the
new private directory is explicit. Rotation does not retroactively revoke old
copies or running approved applications; signed expiry and transaction cleanup
retain their documented supervisor/daemon limitations. Change actual provider
credentials with the provider, then import reviewed replacement data into a new
private generation. ANV does not call provider APIs or operate a credential proxy.

New authorities deliberately prevent approval replay across generations rather
than copying signing keys and potentially stale consumed-approval receipts.
Original generations preserve their own authority/receipts. New public-output
failure may leave an authenticated private generation for owner inspection; no
recursive rollback deletes user material. `refs` repairs the public output safely.
Underlying file/directory durability limits are in NATIVE_STORAGE.md. These tests
do not claim exhaustive power-loss recovery or a fresh independent final audit.

V1 records still decode with exact original semantics. Conversion to a new V2
generation additionally requires portable V2 names/count/value limits. A legacy
case-distinct A/a document or one exceeding V2 limits can be read/backed up but
rotation/recovery refuses before creating a destination; it never silently drops
or renames values. Resolve such names in separately reviewed owner input rather
than claiming every historical V1 document is convertible.

For V3 migrated generations, backup also preserves the encrypted byte-exact raw
archive and authenticated backup record; rotation/recovery re-encrypt the archive
and values and retain origin metadata with a fresh authority/commit. Missing or
corrupt migration objects refuse; no signing/unlock keys are backed up. See
[MIGRATION](MIGRATION.md). Source projection cannot silently rebind a restored
archive to a different OS/root identity. Full native/VM/online acceptance and final
review remain mandatory; portable trusted-app injection is unfinished.
