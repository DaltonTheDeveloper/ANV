# Phase160 early backend/core design review

Read-only design review against committed `f2c8c8fde261d4e4084c400d07e8c18c59c25de9`. The multi-original implementation is in progress and is not approved by this early report. No implementation edits, tests, credentials/project intake, provider/native actions or delegation were performed. The bounded proposal is compatible with the existing architecture subject to the following requirements; it does not change backend authority or qualify broader product gates.

Keep exact V1 canonical JSON bytes and semantics: the new originals field must be omitted for V1, not encoded null/empty. V2 must have exactly 2..16 strictly sorted originals and an empty/nil legacy tuple, with no ambiguous mixed representation. Validate version before selecting interpretation; never fall back to V1 on malformed V2. The archive's encrypted authenticated version plus its ciphertext hash in the authenticated V3 document/commit bind the representation without a new vault domain. Existing old decoders refuse V2 through unknown-field/version checks. Preserve reserved-object downgrade refusals when archive/commit/authority is missing, mixed or corrupt.

Create one archive iteration/validation/merged-values interface and use it consistently in migrationObjects, loadGeneration, completeMigration, writeMigrated/readback, Backup, Generation, Names, Use and NewProjection. All currently contain direct archive.Raw assumptions. The clearing helper should wipe legacy Raw AND every decoded Originals[i].Raw unconditionally, including invalid/partially decoded versions/counts, rather than deciding what to clear solely by Version. Projection should store every original path/native ID/raw hash while the bytes are live, then release them; it must not retain a raw slice subsequently cleared. Preserve existing unlock/signing/seed/private-root exclusions and projection signatures.

Each input remains a valid nonempty dotenv document. Reject duplicate key names before assignment into the union, including equal values and case variants. Per-file Parse is insufficient, and final Validate cannot detect an exact duplicate already overwritten by map assignment. Then apply the existing 4096-key/per-value/UTF-8 policy to the whole union. Reject duplicate path spellings, native IDs and all promised casefold aliases before destination creation. For Unicode filenames use EqualFold-equivalent comparison, not an assumption that ToLower covers every fold class.

Require archive path strings to round-trip byte-exactly. Current securefs.RelativeName does not reject invalid UTF-8 Unix names; encoding/json replaces invalid UTF-8 in strings. Without validation, the archived original-relative name can differ from the actual name, weakening later replacement-at-original-path exclusions. Prefer utf8.ValidString checks on archived source/relative paths before opening/serializing. Keep native-identity/root geometry checks and nofollow regular single-link reads; do not relax Windows reparse/ACL/storage policy or Unix link/FIFO refusal for batch inputs.

Pin the common source and all original handles through both rechecks. Reopen each original name under the pinned source and compare its identity and bounded bytes; also compare the held original, using Seek/ReadAt rather than reading from its consumed offset. Revalidate named source/public/private bindings and geometry at the publication/commit boundaries. Keep the private destination outside the entire source root and preserve the existing pinned public-parent/inert-reference publication geometry. These are observed consistency checks under the existing trusted/quiescent owner namespace assumption, not an atomic multi-file snapshot or hostile-host writer barrier. Never write/chmod/rename/remove an original on success or failure.

Apply aggregate raw<=1MiB with remaining-budget+1 reads, the existing canonical V3 document<=1MiB limit, and actual encrypted archive<=2MiB including JSON/base64/path metadata/header/nonce/tag. Preflight actual canonical objects before creating a destination; encryptedWrite currently has no generic size check and must not write an oversize archive before readback refuses it. Both migration and later rotation/recovery writers need the same bounds. Preserve create-only partial-state behavior: publication or final recheck can fail after inert public refs exist, but missing authenticated completion must continue refusing every value/names/lifecycle/projection use; no originals rollback is needed.

CLI routing must add migrate-many to the explicit key-file whitelist and source-geometry branch with its new positional layout (SOURCE PRIVATE PUBLIC FILE...), validate 2..16 files before destination creation, and continue using KeyFileForSource. Extra/new-key/runtime/backend flags must not bypass that geometry or reach a backend. Public output may expose sorted inert names, never values/raw data or private fingerprints.

Useful common/native controls include V1 pinned canonical compatibility, V2 roundtrip/mixed-field/ordering failures, 2/16/17 counts, equal/casefold cross-file duplicate keys, aggregate/canonical/encrypted boundary failures, path/ID/link aliases, invalid UTF-8 where supported, and mutation of every original/root at both publication hooks. Actual canonical CLI tests on all six native targets should retain each original's bytes/identity/mode/mtime, prove every original/copy/renamed identity/path replacement exclusion plus a safe projected positive, then authenticate union values through backup/rotation/recovery and reject mixed commits/old keys/old approvals. Preserve existing single-original fixtures and treat names/byte-hash exclusion as the current exact-original policy, not arbitrary secret-content detection. Actual native and full-product qualification remain pending.

Committed baseline SHA256 values:

```json
{
  "internal/vault/migration.go": "c1a17e5e769cbfbf3fc36811c9cda5e32191a49b047d17a6aa4bb6010e0fb4bf",
  "internal/vault/projection.go": "d28e8b86d57fc2d4ed856281994ea5438e5c5398efa13931e0320410e667d68c",
  "internal/vault/lifecycle.go": "06b09a2ec6be366121616eb6c36f020d4e7eedb7cd20fc0e21c62d39e150a3de",
  "internal/vault/vault.go": "d525f10b8bb4b90fe0b2885e684d17a63adecb18b7e6a785b19557de06f2ef06",
  "internal/vault/keyfile.go": "3cd9f28547469bb43409a6bee7217870574901e281a44636541a0d65736cfdb5",
  "internal/dotenv/common.go": "c473c506e5af3e4666d684263d3124ffd5bef11e29ba680d84185057d8c87f9b",
  "internal/securefs/geometry.go": "0235c0099ca7932b532bebd7925395867e47ddbdd884aec3f1d38f08744546d0",
  "internal/securefs/fs_unix.go": "d9a6f3db12b6502136a90571d7f3dbb3223a20bdf46ee1fac3ed5e2a703841f3",
  "internal/securefs/fs_windows.go": "5ed142877f0d4966fa44520610b957c6dd35d5684c0cfae760ac41d8fd91c337",
  "cmd/anv/main.go": "f63a3d199d1a2fcf4294bf45719b7477a2a2ee37ea236d80241660666e92cf63",
  "harness/native_core.py": "1d5945b42161d47f2ea024136566a6e37288b1c245f875b12fd386379d75913b"
}
```
