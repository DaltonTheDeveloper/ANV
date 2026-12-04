# Owner vault quickstart

The cross-platform core is implemented; the full coding-agent product remains
BLOCKED until all mandatory native/backend/online gates pass. Use synthetic
data during development. Install a matching native candidate with the verified
scripts in packaging/README.md. These steps need no account or cloud service.

Choose separate owner-private directories outside repositories, agent workspaces
and mounts. Use absolute paths on your OS; these examples use symbolic directory
names that you replace with those private paths:

```sh
anv vault-init OWNER_KEYS
anv keygen OWNER_KEYS/vault.key
anv vault-init OWNER_VAULT
anv --key-file OWNER_KEYS/vault.key import SYNTHETIC_INPUT.env OWNER_VAULT NEW_PUBLIC.anv
anv --key-file OWNER_KEYS/vault.key list OWNER_VAULT
anv --key-file OWNER_KEYS/vault.key doctor OWNER_VAULT
anv --key-file OWNER_KEYS/vault.key backup OWNER_VAULT NEW_ENCRYPTED_BACKUP
```

Commands and key-file options work natively on Windows too; use Windows paths
and quote spaces normally. Key *paths* may appear in argv; key bytes never do.
The key file is raw 32-byte random material, created/read only with native private
ownership/permission checks. Never stage, mount, commit or share it with an agent.
No command prints its contents. Raw binary stdin remains available for automation.

For key/authority rotation or backup recovery:

```sh
anv keygen OWNER_KEYS/next.key
anv --key-file OWNER_KEYS/vault.key --new-key-file OWNER_KEYS/next.key rotate OWNER_VAULT NEW_VAULT NEW_PUBLIC.anv
anv --key-file OWNER_KEYS/vault.key --new-key-file OWNER_KEYS/next.key recover ENCRYPTED_BACKUP ANOTHER_NEW_VAULT ANOTHER_PUBLIC.anv
```

Use a fresh destination each time. The new generation has a new signing authority;
old signatures cannot authorize it. Existing generations/keys/original input
remain usable and unchanged. Keep keys separate from encrypted backups. Recovery
cannot recover a lost random key or revoke copies/provider credentials. See
design/LIFECYCLE.md. Import still retains its original source in place: secure
copy-only `migrate` and signed `project-stage`/`project-work` are described in
[MIGRATION](design/MIGRATION.md); use that path for a migrated project. Their
full native/VM/online acceptance and independent review remain pending. Existing
unrestricted host agents can read host originals; agents must remain in ANV's
verified sandbox workflow. Never treat import as automatic host protection.
