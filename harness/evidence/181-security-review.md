# 181 bounded Homebrew implementation review

Reviewed the six frozen package/fixture/test/workflow/source-fingerprint files, then the narrow driver fixes. **No unresolved concrete blocker remains in this bounded scope.** Original and final hashes/copies are retained under `/workspace/scratch/anv-security-181-5s79rfam`. No Homebrew/Ruby, install/uninstall, network/sandbox, root/provider action or candidate executable was run by this reviewer.

## Findings and fixes

**F1 — Medium, shared-prefix automatic removal was not disabled — fixed.** The initial environment suppressed install cleanup/upgrade but omitted HOMEBREW_NO_AUTOREMOVE. An automatic orphan cleanup during uninstall could affect preexisting formulae; checking the baseline afterward would only detect damage. Final driver supplies the flag for every brew command and, before install, requires brew config to recognize it and five other no-mutation/cache switches as set. The author reports cached Homebrew SystemConfig source prints recognized boolean EnvConfig settings; I did not independently execute or attest the installed Homebrew. Actual native behavior remains a prerequisite, not inferred from environment text alone.

**F2 — Low, untap assumed its empty namespace remained present — corrected.** The initial post-untap path required namespace identity then rmdir. Homebrew versions may remove that empty parent themselves. Final code checks the owned namespace before each command; after acknowledged own untap, the tap must be absent. An already absent namespace succeeds; a present namespace must still be the original non-symlink empty directory before its one rmdir. No recursive/force/unknown-path cleanup was added. This was a pre-native compatibility assumption, not a reproduced installed-version failure here.

## Other reviewed boundaries

The unprivileged builder snapshots a bounded held regular no-follow input, binds its independent SHA and thin Mach-O machine/type label, and creates fixed USTAR/gzip metadata plus keyless development provenance. Exact archive inventory rejects links/special/duplicate/extra/changed/setid entries. Local URI percent encoding and a non-interpolating Ruby literal keep caller path text out of Ruby syntax. The formula contains only fixed install/test behavior and a macOS/architecture requirement; no dependency/service/extra execution hook or remote archive exists. Publication uses new paths only. Header labels and same-host archives are not native/source/signature attestations.

The native driver binds source-matched native-core bytes/runner information and existing trusted Homebrew prefix/repository/script identity. All brew invocations are wrapped in the mandatory fixed deny-network sandbox. The local-loopback outside positive, inside startup positive and specific inside EPERM/EACCES/no-HTTP result distinguish a failed client from the proposed denial; these were inspected, not run. Required missing cached tools/source/Ruby must fail, with no network/privilege/bootstrap fallback.

Existing formula/rack/bin/opt targets refuse before installation. A uniquely created local tap, checked formula/archive/keg and exact new installation are used; only acknowledged own keg/tap cleanup proceeds. Failure retains state. Previous formula versions and synthetic sibling data are checked. Homebrew/host are trusted; this is not an arbitrary-formula sandbox or ANV macOS agent/VM admission. Producer exit0 and actual native receipts are required beyond a surviving final JSON file. Workflow adds only the two macOS steps/external artifacts, and source fingerprint/CI register the new driver/tests.

## Checks actually run and limits

In the copied initial snapshot: `python3 -m unittest discover -s harness -p test_homebrew_package.py -v` — four groups PASS0.016s. They use inert Mach-O-header bytes and test deterministic archives across umasks, URI injection, intake/existing-output refusals and hostile repacked archive facts. No inert payload is executed. The other five initial source files remain unchanged; final driver changes were reviewed statically, not through native or additional runtime tests.

Final driver SHA25683e739313a460086d44e590516aebfffa7ee029cb333053bf67e4094446a69af; all six observed hashes match the final author manifest. Actual macOS AMD64/ARM64 offline local-tap install/test/uninstall and network enforcement remain pending. No publication, independent-host reproduction, full-product/backend/online gate or release readiness follows. The original early report and initial concern history remain intact.
