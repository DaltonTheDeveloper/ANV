# 184: supported custom-prefix macOS package fixture

Pulled first; read AGENTS/handoff/final report/release gate and changed the
mandatory completion contract first. Same branch/draft PR #2; no merge, publish
or force push. All80 mandatory aggregate gates are unchanged and pending; full
cross-platform release remains BLOCKED. Goal active. No Go/runtime/guard change.

## Concrete implementation

Source90 ARM64 original controls pass, then Homebrew's inner sandbox_apply fails
under the mandatory outer policy. [Original failure](183-podman-results-macos-blocker.md).
The new explicit disposable-runner launcher stages exact Git-blob-matched fixture
code and exact native candidate/report inputs into root-owned read-only storage.
It clones the existing native cached Homebrew commit by local file transport
with no shared Git objects/alternates, then copies existing Ruby/bundle caches.
Cache snapshots have finite file/count/total bounds and reject external/dangling/
absolute links, hardlinks, specials, set-ID files and changed bytes. No Internet
bootstrap, source patch, inherited-sandbox descriptor spoof or default fallback.

Setup creates a random fresh name/UID, disabled-login staff-only account. UID,
native account record, actual groups and an exact root sudoers-denial query are
required. Only the newly created prefix/home/evidence paths change ownership.
Original Homebrew/caches and native inputs retain their bytes and ownership.
The process drops supplementary groups/GID/UID, empties stdin/environment and
closes extra descriptors before executing the staged fixture. Setup and failed
states are retained; no user deletion/force cleanup/repair of an existing install.

The supported HOMEBREW_AVOID_NESTED_SANDBOXING setting is required and must be
recognized. Actual native Ruby checks must establish nested outer-sandbox
detection, non-default custom prefix and Ruby/repository paths in the fresh copy.
Every brew command still uses the identical PROFILE. Existing IPv4/IPv6 startup/
positive/denial and private/outside/alias/prefix/parent Unix bind/connect controls
still run under the actual dropped user/environment/profile. A fixed harmless
sudo attempt runs outside the policy as a separate administrative negative,
after root's sudoers query, so a sandbox refusal cannot masquerade as lack of
sudo entitlement. No Homebrew command runs outside the mandatory policy.

Native CI now calls this launcher instead of installing into the runner's
default prefix. Candidate byte/version/brew-test checks, owned uninstall/untap,
prior-formula and synthetic-original retention, failures and180s command bounds
remain. Completion source paths include the new setup dependency. This is
trusted synthetic package administration, never macOS agent/backend admission.

## Independent early review and corrected findings

[Early review](184-early-review.md) considered the supported fixture architecture
before implementation. [Final bounded review](184-security-review.md) and its
[four-path hash manifest](184-security-review.hashes.json) retain two Medium findings:

1. The original sandboxed sudo negative was ambiguous. Root now queries exact
   new-user sudoers entitlement and the actual dropped-user attempt runs outside
   the policy. Groups alone are not substituted for that oracle.
2. A clean Git check followed by mutable working-tree reads did not associate
   staged bytes with the claimed commit. Every fixed source byte stream now
   matches its captured-commit blob, with post-stage HEAD/clean bracketing.

Original review snapshots and manifest are retained as184-initial-* files.
The first on-disk snapshot captured F1 correction already in progress; it is
NOT an exact copy of the originally observed defective F1 lines. F2's missing
comparison is present. The report states that distinction. Final four-path hashes
match the reviewed pre-merge implementation. A subsequent pinned Homebrew source
check showed its bundle cache contains tracked libraries. The
[bounded merge addendum](184-security-merge-addendum.md) and
[exact new hashes](184-security-merge-addendum.hashes.json) cover the final helper
and test. It requires an exact existing subset, preserves matching file/link
entries and adds only missing validated entries. Directory mtimes can change
when children are added. [The exact delta](184-bundle-merge.diff.json) permits
reconstructing the prior helper by reversing its unified_diff JSON payload. No concrete scoped blocker remains. This static
review does not qualify native sudo/account/SBPL/Brew behavior.

## Actual local verification

`python3 -m unittest discover -s harness -p test_homebrew_package.py -v`:
nine checks PASS: four existing archive/URI/refusal groups plus real cache
copy/internal-link/no-shared-inode, external/absolute/dangling/FIFO refusal,
hardlink/set-ID/budget/existing-output refusal, mutated-copy refusal and exact
tracked-bundle subset merge with no overwrite/tampered/extra-entry refusal.
`python3 -m unittest discover -s harness -p test_completion.py`:12 PASS1.147s.
`python3 -m unittest discover -s harness -p test_source_archive.py`:4 PASS0.521s.
`python3 harness/completion.py`: contract metadata PASS, completed0/80, BLOCKED.
Python compilation and git diff --check pass. No Go changes; unchanged Go tests
were not repeated for this fixture-only increment.

The reviewer separately ran six unprivileged Linux cache-intake controls.
[Original control program](184-review-copy-controls.py) and
[log](184-review-copy-controls.log) are retained; its exact helper bodies match
the pre-merge reviewed snapshot. The addendum separately ran the new subset
merge/tamper/extra-entry group, repeated-short-write success and EIO/FD-closure/
retained-partial-refusal controls on final source.
[Original write controls](184-review-write-controls.py),
[write log](184-review-write-controls.log) and [merge log](184-review-merge-test.log)
are retained. Neither author nor reviewer ran macOS, root provisioning,
sudo, native Ruby, SBPL or Homebrew locally. No native success is claimed.

## Runnable native prerequisites and remaining work

Use a DISPOSABLE native macOS AMD64/ARM64 runner. It must have completed matching
native-core output at a clean source commit, native cached Homebrew/Ruby/bundle,
/usr/bin/sandbox-exec, /usr/bin/git, /usr/bin/dscl, /usr/bin/sudo, staff/admin/wheel
group records, a trusted Python and explicit root fixture administration via
passwordless runner sudo. No account credentials or project secrets are used.
The source/native inputs must be regular bounded files; cached links must remain
within their copied cache trees. Fresh output/account/UID/prefix and exact native
no-sudo/nested/Ruby/profile controls are mandatory. Missing/unsupported facts
refuse and retain the exact failed setup command/state.

```sh
sudo -n /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
  "$(command -v python3)" harness/homebrew_fixture.py NATIVE_CORE_OUTPUT \
  /absolute/new-evidence --provision-local-user
```

The existing native-core workflow runs this separately on macos-15-intel and
macos-15. The homebrew-development-darwin-* artifacts retain setup/command/pending
bytes even on failure. Require actual complete producer0 plus exact installed
candidate/version/test/removal/original-retention receipts before claiming a
package component pass. Readable JSON or these local tests cannot replace it.
The successful setup account/prefix remain intentionally recorded on the
disposable runner; package uninstall removes only its owned ANV keg/tap.

Continue the full common native/desktop VM/no-share/WSL2 coding path, PTY/cancel/
recovery, explicit enforced network policy and separately limited real online
Codex/Claude/generic agents, trusted application injection/faults, final six-target
packages/repro/attack matrix and independent final review. Runner/account choices
for those broader gates remain owner-deferred. No Linux subset or package fixture
completes the release; no defensible full-product date is established.
