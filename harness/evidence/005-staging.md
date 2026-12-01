# Staging acceptance — 2026-12-01

`make verify GO=/workspace/scratch/toolchain/go/bin/go`: PASS with Go 1.27.4.
Race tests, vet and trimpath CLI build passed. Minimum module language version
raised to Go 1.25 for os.Root.MkdirAll/Chmod; CI follows go.mod.

Synthetic tests passed: explicit-selection snapshot, retained manifest digest,
actual unified-patch application using system patch --batch --fuzz=0 -p1,
wrong review digest, baseline tamper detection, path traversal, absolute and
hidden paths, whitespace/duplicate/reserved paths, symlinks, hardlinks, NUL,
unterminated text, extra files and edited-tree symlinks. Input validation failures
were checked to leave no new snapshot directory. No real project data used.

Scope: text edits to selected existing files only. Read-only snapshots are bound
by a retained digest, not assumed immutable against same-UID host processes.
Staging is not a source mount and does not establish trusted-run approval.
Independent review remains pending.
