# Copy-only migration and signed source projection

Implemented owner commands (experimental; full release gate remains BLOCKED):

```text
anv --key-file /private/keys/vault.key migrate PROJECT_ROOT config.env NEW_PRIVATE PROJECT_ROOT/.anv
anv --key-file /private/keys/vault.key migrate-many PROJECT_ROOT NEW_PRIVATE PROJECT_ROOT/.anv config.env .env.local
anv --key-file /private/keys/vault.key project-stage NEW_PRIVATE PROJECT_ROOT NEW_SNAPSHOT .anv main.go go.mod
anv project-work NEW_PRIVATE/owner.pub NEW_SNAPSHOT REVIEWED_DIGEST IMAGE_SHA256 NEW_PATCH /program
```

Use absolute native paths as appropriate on Windows. Key generation and private
directory setup are in [OWNER_QUICKSTART](../OWNER_QUICKSTART.md). The source root
is the entire owner-declared project, not just the dotenv's containing directory.
The private root must be new, outside that whole root, on supported private
storage. The public output must be new and inside the source root. Parent
namespaces and the owner host are trusted. An agent never runs these owner
commands or receives their keys.

Migration opens only a no-follow, single-link regular original (at most1MiB),
rejecting link components and relative-path ambiguity. It parses one bounded
snapshot using the common non-evaluating dotenv parser. It never opens the
original for write, renames/unlinks it, changes its permissions, or deletes it.
Copying supports different filesystems without a copy-and-unlink fallback.

`migrate-many` (implemented in160; fresh six-native acceptance pending) explicitly
selects2–16 originals from the same declared root. The combined raw inputs must
fit1MiB. Every file is parsed independently, then names are merged without
precedence: duplicate names, including case-insensitive collisions and equal
values, refuse before output creation. No `.env` discovery, interpolation or
last-file-wins behavior is inferred. Names/paths must round-trip as UTF-8; links,
duplicate native identities and Windows case-fold path aliases are refused.
Each selected file must contain at least one valid binding under the existing
parser policy; empty or comments-only member files are refused.
The canonical merged document still has its1MiB bound. Canonical archive plaintext
is capped at2MiB minus1024 bytes of reserved envelope room, so the encrypted archive
fits the existing2MiB read bound before any destination is created.

The authenticated archive retains explicit version2 and a sorted list of every
original's path, identity and exact bytes. Legacy single-original archives keep
their version1 schema and canonical bytes. A version2 archive cannot include the
legacy original fields, use another version, reorder/drop/duplicate inputs or
disagree with the canonical vault map. Loading does not repair or normalize it.
Older binaries refuse the new archive field; they cannot reinterpret the generation
as vault-only. All originals remain at their original locations.

The new private generation has separately AES-GCM encrypted objects:

- `original.bin`, authenticated domain `ANV-ORIGINAL-1`, stores exact raw bytes
  (including BOM/comments/quotes/CRLF), native source/file identities and private
  origin paths. JSON/base64 expansion has a separate2MiB ciphertext bound.
- `vault.bin`, authenticated domain `ANV-VAULT-3`, stores the canonical value map
  and the original archive's ciphertext hash. The canonical map/envelope must
  fit1MiB. V1/V2 vault readers remain compatible with their existing formats;
  V3 cannot be decoded through the standalone legacy document reader.
- `migration.complete`, its own authenticated domain, binds both ciphertexts and
  the new public signing authority. It is created last after authenticated
  read-back, exact raw/map agreement, unchanged original identity/content checks
  and create-only inert reference publication. No raw fingerprint or origin path
  goes in the public `.anv` file.

The private root has a fresh signing authority. Files are exclusive creates,
flushed and directories synchronized where the platform supports it. Windows
write-through/file flush does not claim POSIX directory or physical power-loss
durability. There is no atomic commit across these arbitrary filesystems.
Held read handles pin the inputs but do not lock out owner changes, including on
Windows. Every original and both named parent roots are checked before public
publication and again before completion. These are sequential checks under the
trusted, quiescent owner namespace prerequisite, not an atomic multi-file snapshot
or protection against a hostile same-identity host writer.
Cancellation or a write/publication/sync failure can leave inspectable private
partial outputs and an inert public file. Without a valid completion record,
V3 names/doctor/refs/use/backup/rotate/project-stage refuse. Preserve partial
outputs and repeat migration into new destinations; no automatic destructive
rollback or partial completion repair is implemented.

Backup authenticates the whole migrated generation and stores only the encrypted
vault, original archive and a separate authenticated backup record. It copies no
unlock key, signing key or consumed approval. Rotation/recovery re-encrypt both
objects under a different key, preserve the exact archive and origin metadata,
and create a fresh authority/commit. Existing V1/V2 backups remain vault-only.
Recovery of an encrypted generation works without opening the historical original.
Its source projection remains bound to the historical OS/root identity; moving
to another source root/host requires a future explicit rebind protocol. No raw
original printing/export command is provided. Original copies and old authorities
remain usable with their old keys; no retroactive revocation is claimed.

`project-stage` must authenticate a complete migrated generation. Its policy
checks the actual pinned source-root native identity and current geometry. It
refuses snapshots inside the private root, known original paths/native file
identities (including renamed files), and exact raw-original copies. Checks run
on the exact opened file and bytes that are copied, before output creation. The
private fingerprint is never serialized into the public snapshot. Reviewed file
selection remains required: this is not discovery of unrelated/transformed
secrets, and covers every explicitly migrated original in this generation.
Rotation, backup and recovery preserve that entire exclusion set without implicitly
rebinding it to another OS/root.

The current unlock key, full canonical signing key and signing seed also have
private in-memory exact-file fingerprints; any exact selected copy refuses.
The signing seed is included because it can recreate the authority independently
of the full key file. `--key-file` migration/staging checks the pinned key parent
against native source-root ancestry before reading/dispatching, refusing a key
inside that source. Explicit empty source arguments refuse. Keep keys outside
all source roots anyway: stdin reveals no key-file location, and these checks
do not discover embedded/encoded/edited copies, old-generation keys or unrelated
credentials. No such fingerprint is published or forwarded to a runtime.

The output has a distinct V2 manifest and an Ed25519 attestation under the
`ANV-PROJECTION-1` domain. `project-work` requires the separately supplied owner's
public authority plus the exact reviewed manifest digest. It refuses a V1 legacy
snapshot, wrong authority, missing/changed signature or changed selected bytes.
The same signature/digest checks repeat before patch export. No private policy,
authority path, key, original or host directory is sent to the container; only
the selected reviewed bytes enter its private memory workspace. The fixed Linux
Docker isolation and freeze-before-export policy are unchanged.

Legacy `import`, `stage`/`work` retain their historical explicit-selection
contract and do not enforce migrated-original policy. They are not an automatic
fallback from the new path and do not satisfy migrated/online completion gates.
An unrestricted host agent can still read the preserved original. Use ANV's
verified isolated workflow; ignore files are not a security boundary.

Actual verification is recorded separately. Native unit/CLI migration, real
cross-filesystem, fault/power-loss, WSL2, VM/backend and online-agent results must
not be inferred from local Linux tests or cross-compilation. Portable native
trusted-application injection, PTY, expanded file operations, explicit online
network/auth policies, full backend matrix and package-manager formats remain
unfinished mandatory product work.
