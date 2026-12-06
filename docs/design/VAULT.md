# Experimental vault interface

`anv vault-init NEW_PRIVATE_DIRECTORY` initializes native private storage. Existing
storage is validated, never silently permission-repaired. Unix owner/mode and
ACL checks and Windows owner SID/protected DACL checks are platform-specific;
see NATIVE_STORAGE.md for actual acceptance status and filesystem limits.

`anv import INPUT PRIVATE_DIRECTORY PUBLIC_ANV` reads exactly 32 raw random key
bytes from stdin (through EOF), parses common literal dotenv, encrypts canonical
V2 JSON with AES-256-GCM and a
fresh random nonce, and exclusively creates PRIVATE_DIRECTORY/vault.bin (0600).
The directory must already exist and satisfy native owner-private checks. On Unix,
it must be owned by the current UID and deny group/other access, including extended
ACLs on macOS. Windows uses a protected owner/SYSTEM/admin DACL rather than chmod.
Files are bounded and must be regular; links and reparse points are
refused. Choose paths under owner-controlled parent directories. Host same-UID
adversaries remain outside this storage boundary.

The key is a random 256-bit key, not a password. There is no password derivation.
Keep it outside the repository and agent workspace, under owner control. Import does not persist its unlock key. Explicit keygen can create a raw random
owner-private key file; --key-file reads it without argv key bytes. No environment
variable supplies the key. Keep generated files outside agents and separate from
backups; see ../OWNER_QUICKSTART.md. Do not use real
credentials during this release-candidate development.

`anv list PRIVATE_DIRECTORY` and `anv doctor PRIVATE_DIRECTORY` take the same
key stream. List prints sorted names; doctor prints only vault status. There is
no secret-value output operation. Public output contains only NAME=anv://NAME.
Unknown/incomplete commands fail closed.

Import is create-only. It preserves INPUT. If public-file creation fails after
encrypted save, the encrypted vault may remain; ANV reports failure and does not
roll back or delete source/vault files. Encrypted backup and fresh-generation key rotation/recovery are implemented;
see LIFECYCLE.md for retained-old-copy and key-loss limits. Secret-value export
is intentionally absent. Do not repeat import expecting overwrite. Key loss means data loss
unless the owner retains the original source or an independent backup.

Encryption protects stored bytes, not a compromised owner session. stdin key
entry alone does not implement owner-only trusted-run approval. Trusted run uses
the separate signing authority described in [owner approval](OWNER.md).
Unix import flushes ciphertext and the private directory entry. Windows uses
write-through exclusive create and file flush; no portable POSIX directory-sync
guarantee is claimed. Exhaustive power-loss recovery is unverified. V1 stored
dotenv retains its original parser semantics; V2 never falls back after a decode
failure. Multiline storage still cannot cross Docker's line-oriented trusted
environment transport; CR/LF values fail closed pending a lossless implementation.

`migrate` additionally creates a V3 generation bound to an encrypted byte-exact
original archive and authenticated completion record. Every value/name/lifecycle
operation verifies those bindings; missing/corrupt archive or commit refuses.
V3 never downgrades to the standalone V1/V2 decoder. See [MIGRATION](MIGRATION.md)
for transaction/failure, backup and source-projection semantics.
Legacy-format files in a directory containing reserved migration/archive records
refuse rather than silently dropping archive tracking. Owner signing verifies
the full canonical seed-derived Ed25519 key and its separately stored public key.
