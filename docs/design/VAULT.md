# Experimental vault interface

`anv import INPUT PRIVATE_DIRECTORY PUBLIC_ANV` reads exactly 32 raw random key
bytes from stdin (through EOF), parses INPUT, encrypts it with AES-256-GCM and a
fresh random nonce, and exclusively creates PRIVATE_DIRECTORY/vault.bin (0600).
The directory must already exist, be owned by the current UID and deny all group
and other permissions. Files are bounded and must be regular; final symlinks are
refused. Choose paths under owner-controlled parent directories. Host same-UID
adversaries remain outside this storage boundary.

The key is a random 256-bit key, not a password. There is no password derivation.
Keep it outside the repository and agent workspace, under owner control. No key
is persisted by ANV and no environment variables supply it. Do not use real
credentials during this release-candidate development.

`anv list PRIVATE_DIRECTORY` and `anv doctor PRIVATE_DIRECTORY` take the same
key stream. List prints sorted names; doctor prints only vault status. There is
no secret-value output operation. Public output contains only NAME=anv://NAME.
Unknown/incomplete commands fail closed.

Import is create-only. It preserves INPUT. If public-file creation fails after
encrypted save, the encrypted vault may remain; ANV reports failure and does not
roll back or delete source/vault files. Recovery/export/rotation are not yet
implemented. Do not repeat import expecting overwrite. Key loss means data loss
unless the owner retains the original source or an independent backup.

Encryption protects stored bytes, not a compromised owner session. stdin key
entry alone does not implement owner-only trusted-run approval. Trusted run uses
the separate signing authority described in [owner approval](OWNER.md).
Successful import flushes both ciphertext and the private directory entry;
exhaustive power-loss recovery is unverified.
