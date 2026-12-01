# Review and artifact procedure

Do not publish or merge while the release gate is blocked. Review role brief:
harness/roles/REVIEW.md. Record findings, severity, reproduction and remediation.
The implementation author's checks are not independent review.

Current separate automated implementation review is recorded in evidence 013;
baseline artifact verification is 014. Workspace implementation-author acceptance
and refreshed artifacts are in 016–017; the earlier review does not cover the new
code. READY_EXPERIMENTAL is restricted to the
Linux/offline subset. Merge/publication still require explicit owner authorization.

1. Use a clean branch and the pinned CI compiler (Go 1.27.4); record exact toolchain and source revision. Go 1.26 is the language/API minimum, not the candidate compiler.
2. Run make verify, make verify-isolation and the synthetic demo.
3. Review all trust boundaries and resolve critical/high findings.
4. Run scripts/build-release.sh from each of the six actual native hosts using
   a clean checkout. It builds that host's target, refuses an existing output
   directory, and publishes nothing. Native Darwin requires system SDK/cgo;
   API-less cross-builds must never be packaged as usable vaults.
5. The native driver builds twice with separate empty caches and checks all
   bytes/checksums, then executes the exact candidate. Assemble six outputs with
   scripts/assemble-candidate.py; this labels them development-core-only and
   cannot waive the full completion contract. Verify SHA256SUMS and compare
   independently built matching-platform candidates across legitimate hosts.
6. Record target/runtime gaps. Cross-build success is not macOS guard proof.
7. Update docs/control/FINAL_REPORT.md and RELEASE_GATE.json truthfully.

The Homebrew formula is packaging/anv.rb.template. It deliberately contains a
checksum placeholder and a future URL. It is not installable until the owner
explicitly authorizes publication, verifies platform checksums and updates it.
No release, tag, package upload, merge or external announcement is authorized by
these build instructions.
