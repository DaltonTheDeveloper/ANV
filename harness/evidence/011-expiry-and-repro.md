# Signed expiry regression and cross-host reproduction — 2026-12-01

## Expiry finding and remediation

Medium finding: approval was checked before Docker preparation, but the runtime
context was not bounded by the signed expiry. A delayed start or already-running
program could therefore outlive the owner's signed expiration.

Trusted execution now derives a context deadline from the signed expires_unix,
in addition to the existing caller timeout. Cleanup uses its separate bounded
context so expiration does not disable removal.

The real TestRealTrustedExpiry creates a valid synthetic plan, observes the
container running, requires failure at expiry and checks that stopped/running
container metadata is absent afterward. No mock is used.

Regression control: the new test ran in a detached checkout of
50f7b3f645cf871664d5aedd5e1144b224501c28 against the existing synthetic labelled
image sha256:de32bd11b2ee24197fc9a59f590e674a3b5f4731651bff17dd6c7df949650ef9.
It failed as expected: trusted execution outlived signed expiry (7.40 seconds).
The fixed checkout passed against that same fixture (4.30 seconds). The complete
local make verify and make verify-isolation also passed, including the new case.
All values and signing authority were synthetic and disposable.

## Historical artifact verification before the expiry change

CI run 46596128583 passed Linux/macOS core plus pinned vulnerability scans,
Linux isolation and artifacts. Head was 50f7b3f; checkout/source archive used
GitHub's PR merge commit 1ce99fa539b1637d6984907a6792888113de169c.
Artifact ID 15460489797 had ZIP SHA256:
819bf74b4401f36a02f88feb83d36560fdce3091a21aa544bdbd16e7cee58af5.

The downloaded ZIP digest and every internal checksum verified. All four binary
files were byte-identical to local candidate-final-a built at 969897f, using
Go 1.27.4. Git comparison confirmed identical application package paths across
those source trees. Archives/commit metadata naturally differ. Binary-mode
vulnerability checks also passed all four local targets with govulncheck v1.10.0.

Those binaries predate the expiry correction and are historical evidence, not
the final hardened candidate. New artifacts and checksums must be rebuilt and
verified after committing the expiry change. Independent review is still pending.
