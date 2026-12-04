# Migration correctness remediation and source packaging

Baseline3407848 passed all six actual native jobs, including the new Linux amd64
and arm64 different-filesystem/kernel-write-failure steps. Its combined candidate
assembly correctly refused differing native Git-generated source tar streams.
That failed assembly is preserved in the adjacent log and API run record. The
exact source/archive difference was not retrieved because current artifact ZIP
downloads through this Cloud remain blocked; no content-equivalence assumption
was used to waive the failure.

Source packaging now reads exact committed Git blobs directly and fixes archive
paths, Git executable modes, directory entries, uid/gid/names and timestamps.
The gzip header has no filename/current time. Assembly independently hashes each
archived file with Git hash-object against ls-tree, validates exact file/directory
coverage/modes and the included source commit, and still requires equal native
uncompressed tar bytes. Working-copy changes and checkout EOL preferences are
never used to normalize source contents. Real Git fixture tests check CRLF,
binary bytes, executable mode, dirty working-copy exclusion, deterministic output
and changed archive-content refusal. They pass locally and are added to contract
CI and every native driver. Six-native packaging execution is pending this fix.

The narrower read-only correctness review completed after the initial automated
flag interrupted the broader turn. Its findings/remediation report is preserved
in026-independent-migration-correctness.md with exact tested file hashes. It
independently confirmed and verified fixes for:

- C1 Medium: mixed same-key legacy/migration state could omit the raw archive
  from subsequent backups/generations. Reserved migration objects now prohibit
  a legacy downgrade, while clean V1/V2 storage remains supported.
- C2 Low: a corrupt Ed25519 seed with an unchanged public half could report
  success with an unusable signature. Both signing routes now require the full
  canonical seed-derived key plus matching owner.pub before producing output.
- C3 Low: a renamed/replaced source or public-parent directory could yield a
  false migration completion. Public creation uses a pinned parent handle and
  both named directory identities are rechecked around publication, along with
  the pinned original's identity/bytes.

The regression tests fail before each fix and pass afterward. Independent
focused and broader vault/stage/securefs race tests pass on Linux amd64; command
logs and source hash manifest accompany the report. The original files remain
preserved. This review concerns ordinary code correctness/data preservation;
native proofs for these changes and final full-product security review remain
pending. It does not certify source packaging, VM/backend or online profiles.

The full goal remains ACTIVE; all 80 gates remain incomplete, release BLOCKED.
No merge, tag, publication or external announcement is authorized.
