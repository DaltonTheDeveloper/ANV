# ANV private-key projection hardening addendum

Review date: 2026-12-01. Independent delegated review; baseline `7e0fd29`.
Scope: owner projection/key-file workflow only. Repository files were read-only
for this reviewer. All tests used disposable local synthetic fixtures, without
real credentials, external targets, runtime deployment or container execution.
This is separate from the prior three-finding migration review.

## Findings and remediation

**C4 — Low, conditional owner-workflow hardening gap.** Baseline NewProjection
excluded the original dotenv object/content and private-root geometry, but did
not exclude exact copies of the current unlock or signing material elsewhere.
An independently constructed 32-byte LF-terminated text unlock key was admitted
as a selected file; the signed snapshot loader accepted its exact bytes. A
canonical synthetic Ed25519 authority whose seed was LF text likewise allowed
a selected exact seed copy. The key and source placement violated the documented
owner prerequisite; these tests demonstrate a useful explicit refusal beyond
that prerequisite, not a demonstrated compromise of container isolation.

The fix stores only private in-memory SHA-256 fingerprints of the current unlock
key, full canonical Ed25519 private key, and seed. It derives the signing hashes
through signingPrivate, clearing the temporary signing bytes, and compares them
to the same bytes read for copying. Including the seed is necessary: full64-only
matching would miss a seed that recreates the authority. No fields, key bytes or
fingerprints were added to public manifests, attestation data or receipts.
Independent unlock/seed regressions now pass; the persistent production test
also directly checks full-key refusal. Ordinary source staging remains covered
by the package suite. Status: verified in the tested Linux amd64 after-state.

The CLI additionally refuses a --key-file parent inside the declared migration
or project-stage source. KeyFileForSource pins the key parent, compares its native
identity with the resolved parent, checks native ancestry against the source,
and opens the final key through the pinned parent before a bounded private read.
The prefix retains this path context before recursive dispatch and validates
command argument counts first. Independently verified same-root/nested refusal,
source symlink alias/key-parent symlink alias refusal, lexical-sibling allowance,
helper empty-source refusal, and both CLI commands refusing internal key files.

**C5 — Low, pre-commit implementation edge case.** In the first working-tree CLI
version, source == "" was both a sentinel and a supplied argument. An explicit
empty migrate source skipped KeyFileForSource while Migrate normalized the empty
path to CWD. A disposable cwd fixture independently confirmed migration success
with a key under CWD. The final fix rejects explicit empty source arguments in
the prefix and in Migrate. The same reviewer regression now passes.

## Verification and source identity

Actual environment: UID 1000, Linux x86_64, Go 1.27.4 linux/amd64. Isolated checkout
of baseline7e0fd29, overlaid with the files in final-after-sha256.json; reviewer
regressions were written only in that scratch checkout. Environment variables:
`GOOS=linux GOARCH=amd64 CGO_ENABLED=1 GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local`.
Actual Go binary: `/workspace/scratch/toolchain/go/bin/go`.

```sh
go test -race -count=1 -v ./cmd/anv ./internal/vault -run '^TestReview'
go test -race -count=1 ./cmd/anv ./internal/vault ./internal/stage ./internal/securefs
```

Both final commands exited 0. All focused cases and all four packages passed.
Baseline expected-refusal tests exited 1, confirming admitted exact key copies
and internal key-file paths. Intermediate combined tests exited 1 only for C5.
Evidence directory: `/workspace/scratch/anv-key-projection-review-_i1jxp29/`.

- `before.log`, `geometry-before.log`: baseline confirmations.
- `combined-after.log`: intermediate empty-source failure and other passing cases.
- `final-after.log`, `packages-after.log`: independent final passing runs.
- `final-after-sha256.json`: exact SHA-256 of all seven overlaid files.
- `repo/internal/vault/review_key_projection_test.go`, `review_key_parent_test.go`
  and `repo/cmd/anv/review_key_geometry_test.go`: independent runnable regressions.

After-state source hashes:

```json
{
  "cmd/anv/main.go": "fff941d9c2b447eb9c2fe3871d5ba015603c0e9ed436280a448044d863e42da4",
  "cmd/anv/main_test.go": "46c338a11bef890408383bf2f1db7ce9a90c713beaebe49f30030fdfcfda9f15",
  "internal/vault/keyfile.go": "3cd9f28547469bb43409a6bee7217870574901e281a44636541a0d65736cfdb5",
  "internal/vault/keyfile_test.go": "6326e273a23133b124649efaf16291f33da4c937925ca5f70aadb37f03024ea5",
  "internal/vault/projection.go": "d28e8b86d57fc2d4ed856281994ea5438e5c5398efa13931e0320410e667d68c",
  "internal/vault/migration.go": "c1a17e5e769cbfbf3fc36811c9cda5e32191a49b047d17a6aa4bb6010e0fb4bf",
  "internal/vault/migration_test.go": "6e5e13e5e03bf3da28a8630b4fee0a064e651f97983e09f4f22f519bff9ea359"
}
```

## Limits and remaining native evidence

These are current-key, exact full-file checks. They do not discover encoded,
embedded, edited or historical-key copies, unrelated credentials, or credentials
already present in arbitrary source files. The stdin key API does not reveal a
key file location and cannot enforce file-parent geometry. Keep documented owner
key storage outside source roots and agent access as a prerequisite. Hash fields
are private implementation data and must never be logged/serialized; they are
not a public proof of secret absence or a general data-loss-prevention system.

Directory identity checks rely on the existing trusted-host, owner-controlled
parent namespace prerequisite; they do not freeze an adversarial host filesystem.
Only the named Linux symlink cases above were actually exercised by this reviewer.
Native Windows/macOS tests, junction/ACL/handle semantics, other architectures,
and final exact committed-candidate CI remain pending. This addendum does not
certify the wider online-agent/backend scope or close the full release contract.
