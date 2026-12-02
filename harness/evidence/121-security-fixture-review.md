# 121 bounded security review: native private-key test fixture

Reviewed HEAD `7deb5f0e135e0a8f475d786d3e34414362ed7c02` plus the sole uncommitted change to `cmd/anv/changes_test.go`. No production code was edited. Source was copied to `/workspace/scratch/anv-security-121-key-fixture-fqdcpzh9` before isolated tests; all scoped hashes still matched the shared repository afterward. No network, daemon, privilege, real credentials, shared-file writes, commits or broad feature review was performed.

**Result: no confirmed defect in this fixture correction, no weakened privacy check and no negative-test bypass.**

The change creates a fresh `keys` child with the public `vault-init` command, then invokes public `keygen` inside it. Both steps must succeed before the original `--key-file` rejection/no-output assertions run. Each legacy/signed subtest has its own temporary root, so the new directory is not adopted or reused. The fixture generates only a synthetic random test key and prints no key bytes.

This matches the existing contract: keygen calls GenerateKeyFile, which requires PrivateRoot before generation; privateWrite retains nofollow/exclusive create, file sync and directory-durability behavior. Unix initialization requests0700, applies native ACL preparation where required, then validates PrivateRoot. Windows initialization uses the existing protected owner/SYSTEM/administrator DACL and validates it. No mode, ACL, ownership, native API, key-reading or CLI allowlist predicate was changed.

The Go1.27.4 testing implementation creates the numbered TempDir child with0777 subject to umask. Thus a generic test directory is not automatically the application's private-storage root under022. The earlier failure was a bad setup prerequisite; accepting that directory in product would have weakened the contract. The revised setup uses the application's existing initialization instead. The unsupported manual-command `--key-file` prefix still rejects in the whitelist before reading a key or dispatching export, and the no-patch assertion remains unchanged.

## Focused observed verification

Offline Go1.27.4 linux/amd64; ANV_*/GIT_* inherited variables removed; GOPROXY/GOSUMDB off, GOTOOLCHAIN local, GOENV/GOWORK off, CGO_ENABLED1; each Go process explicitly runs with umask022:

`go test -race -count=1 -v ./cmd/anv -run '^TestReviewedChangesCLIManualAndProjection$'`

- Baseline test file from HEAD: expected FAIL in both legacy and signed cases at changes_test.go:149, `valid native key fixture`;0.076 s.
- Revised test file, otherwise identical source: PASS in both cases;1.087 s.
- `git diff --check`: PASS. Only `cmd/anv/changes_test.go` differs from HEAD.

Logs are `/workspace/scratch/anv-security-121-key-fixture-fqdcpzh9/before-umask022.log` and `/workspace/scratch/anv-security-121-key-fixture-fqdcpzh9/after-umask022.log`. Test-file SHA256 before: `2e456fbd72e14e6d5782c62d5c23c13084f37fe9177b0b1d5212abe39db9618b`; after: `033736de0853ab04b1fcdb6bffe7e4c8b23095e893b0d32ca9eacdb238c24ed2`. Exact source/evidence hashes: `/workspace/scratch/anv-121-security-fixture-review.hashes.json`.

This confirms local Linux fixture validity and preserves the rejection test. It does not replace the six actual native reruns, prove Windows/macOS ACL behavior here, or relabel the previously failed native runs as passing. Review120 is not reopened or broadened by this correction.
