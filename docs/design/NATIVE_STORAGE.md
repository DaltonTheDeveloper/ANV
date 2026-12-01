# Native storage portability and verified core scope

`anv vault-init NEW_PRIVATE_DIRECTORY` creates owner-private storage rather than
assuming Windows implements Unix chmod. It refuses existing paths. It never
retrieves or persists the 32-byte random encryption key. Import and public refs
remain unchanged. Encrypted backup and fresh-authority rotation/recovery are
implemented in LIFECYCLE.md. Copy-only encrypted original migration and signed
projection are in MIGRATION.md. Evidence029 records actual six-native tests;
portable trusted-app injection and the complete native/VM/online contract remain
unfinished.

Unix opens retain descriptor-relative roots, O_NOFOLLOW, nonblocking type checks,
single-link regular files, owner UID/mode checks and create-only writes. Linux
private storage accepts known local POSIX filesystems and refuses unknown,
DrvFS/9P, CIFS and NTFS/FUSE permission substitutes. WSL2 should place its vault
in the Linux ext4 filesystem; chmod metadata on a Windows mount cannot prove
privacy against Windows identities. Actual WSL2/host-ACL testing is still required.

macOS additionally refuses extended ACLs, queried on the pinned file/directory
descriptor with native fstatx_np/filesec/ACL APIs through the system SDK. The
first native run proved /dev/fd listings did not expose the ACL; that approach
was removed. Native macOS builds require cgo and Apple's system SDK. Builds
without that API fail closed for private storage and are not usable macOS vault
candidates. New empty directories have
inherited ACLs removed before secrets are written. Existing storage ACLs are never
silently changed. Native tests must prove the query sees explicit file/directory
allow entries despite private mode bits and refuses a failed query.

Windows uses handle-relative NtCreateFile, OBJ_DONT_REPARSE, no-follow reparse
options, exclusive FILE_CREATE and opened-handle type/link checks. Alternate
streams, device names, path traversal and ambiguous trailing names are refused.
Private objects are atomically created with a protected DACL allowing only the
current owner, SYSTEM and local administrators (trusted OS administrators).
Existing objects require matching owner SID/protected non-NULL DACL and no broad
allow entries. Unix permission bits are not used as Windows privacy evidence.

Unix file and directory synchronization are preserved. Windows create uses
FILE_WRITE_THROUGH and File.Sync/FlushFileBuffers; no portable owner-accessible
POSIX directory fsync or physical power-loss guarantee is claimed. This platform
durability limit must remain explicit in backup/recovery design and native tests.

The fixed Unix Docker executable selector remains unavailable on native Windows
until its native backend adapter and trust/setup checks exist. Core build support
does not claim a working Windows sandbox or satisfy the full completion contract.
