# Private offline workspace recovery

This opt-in increment covers Linux Docker `work` and `project-work` only. It
does not implement common Podman/VM recovery or change Docker V1 trusted approval.
The full product remains BLOCKED. Actual hosted Docker recovery and six-native private-state/lease/CLI proof are
recorded in evidence040–041. Bounded independent implementation review039 is
complete within its recorded scope; final full-product review remains pending.

Create a new owner-private state directory outside agent inputs, retained
originals and vault/backup directories. Initialization never adopts or repairs an
existing directory. Workspaces receive no state-directory mount or contents.

```sh
anv runtime-init /OWNER_PRIVATE/anv-runtime
anv --runtime-state /OWNER_PRIVATE/anv-runtime work SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program
# The same prefix is supported before project-work OWNER_PUBLIC SNAPSHOT ...
anv backend-recover /OWNER_PRIVATE/anv-runtime TRANSACTION
```

The supervisor reports the random transaction identifier on its stderr. The
private filenames also identify the transaction. No key is accepted by these
commands. The prefix is refused for guard, trusted-run and owner vault commands;
existing calls without the prefix retain their historical nonpersistent behavior.

Before resources are created, a canonical create-only intent binds the fixed
Docker Unix endpoint, engine-ID hash, immutable image, transaction and native
state-directory/lease identities. The lease is flushed and held with an exclusive
nonblocking OS lock until container and volume cleanup finish. An active lease
refuses recovery. Process death releases the lock; this must be tested on each
actual native OS, separately from container/VM enforcement.

Only validated memory-volume mountpoint and immutable container ID are added as
separate private create-only records. No source, argv, selected values, vault
keys, agent auth, full inspect response or provider material is journaled. These
are owner-private cleanup records, not portable backups or signed approvals.
Copying them to another directory changes their native identities and refuses.

Recovery never starts a new session or exports a patch. A paused orphan may
briefly resume its existing processes during unpause and force-removal; its
offline isolation remains in place. Recovery requires the same responsive
trusted Docker engine, rechecks the generated name, transaction label, image and
any recorded immutable ID, and validates the exact named tmpfs volume/path before
destruction. It removes only that ID and, after confirming container absence,
that exact volume. Unknown API failures are not interpreted as absence. No prune,
force-volume deletion, backend switch, host execution or new secret input exists.

A retained `.done` records observed absence; repeated recovery rechecks the actual
resources instead of trusting it alone. Records are retained and never silently
deleted. Owner-only locks and filesystem metadata assume a trusted owner host;
an unrestricted host agent remains outside the security boundary.

Some crash windows deliberately stay unresolved: no acknowledged or observable
container identity; memory-volume creation before its path was durably recorded;
corrupt/truncated records; a changed root/lease/engine; or an unavailable daemon.
Keep the records and retained snapshot. Restore the same engine/connection, then
retry only that transaction. If identity cannot be established, use the existing
exact-object owner inspection procedure in WORKSPACE.md; never reconstruct or
overwrite records to make recovery pass, and never sweep all labelled resources.
SIGKILL can also leave an empty private temporary Docker client-config directory;
no credential is placed in it and this command does not recursively search/delete
host temporary directories. Full fault/daemon/VM recovery remains unfinished.
