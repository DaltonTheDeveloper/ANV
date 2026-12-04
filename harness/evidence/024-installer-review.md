# Installer safety review and integrity-fix verification

Date: 2026-12-01 UTC.
Reviewer: separate delegated automated security-review agent.
Reviewed install/uninstall scripts at 9f9d0d4292a38e5eae931b03fb90d673b3affe68.
Follow-up staging fix: cd3d9e3 (read from that exact Git revision).
Read-only review: no production edits or repository commits.

## Outcome

No arbitrary recursive deletion or direct vault/original-data removal was found
in the reviewed scripts within the documented owner-controlled-prefix and
trusted-host prerequisites. Uninstall computes a fixed binary/receipt path,
requires an exact receipt target and matching binary hash, refuses unsafe final
link/reparse targets, and removes only those two installation resources. Other
files under the prefix remain.

A Medium supplied-source integrity/publication gap at 9f9d0d4 was reproduced on
actual Linux and remediated by cd3d9e3 under the same control. Windows/macOS native
fix acceptance remains dependent on actual native tests; this review did not run
PowerShell or macOS.

## R4 — Medium: unverified executable published before copied-byte verification

At 9f9d0d4, both installers checked the source hash, copied directly to the final
executable path, and only then checked copied bytes. Unix additionally made the
file mode 0755 before that second hash.

If the supplied source changes after its first read, installation correctly
returns an error but leaves unverified code at the normal executable path.
That can be an accidental concurrent download/update or mutable-input condition;
a compromised owner host is not required for the consistency failure itself.
No payload was executed in this review.

Actual Linux control used inotify IN_CLOSE_NOWRITE to observe the first real
checksum reader closing a synthetic source copy, then appended a harmless marker
before the real cat copied it. The real checksum tools and product scripts were
used without mocks or PATH wrappers.

Observed at 9f9d0d4:
- Source mutation observed: true.
- Installer exit: 1.
- Final prefix/bin/anv exists: true.
- Final mode: 0755.
- Final hash equals owner-supplied expected hash: false.
- Receipt exists: false.

The input was a disposable copy of a public native ANV development executable.
The writer was a concurrent process/thread under the same test UID (1000), not
an independently proved foreign-identity attacker. A preliminary attempt to
drop to UID 65534 was unavailable (setuid privilege absent); no second-identity
claim is made. This finding concerns integrity under mutable supplied input, not
a claim of protection from arbitrary same-UID hostile host processes.

## Remediation verification at cd3d9e3

Unix now creates a per-prefix private staging directory, copies at non-executable
mode 0600, verifies staged bytes, prepares the receipt and only then publishes
verified code. Under the same actual inotify input-mutation control:

- Source mutation observed: true.
- Installer exit: 1, "Copied checksum mismatch; nothing published".
- Final executable exists: false.
- Receipt exists: false.
- Remaining owned staging/lock resources: none.
- No payload was executed and no user original or vault was accessed.

This directly verifies the Linux integrity correction for the reproduced
condition. It does not substitute for native macOS or Windows tests.

PowerShell static follow-up:
- A random per-prefix staging directory gets an owner/SYSTEM/admin DACL before
  payload bytes are copied.
- Staged copied bytes are hashed before publication.
- Same-volume File.Move without overwrite publishes only verified payload.
- Cleanup removes only the two known staged filenames and an empty staging
  directory; it does not recursively remove the installation prefix or data.

This is the appropriate structure. Actual DACL behavior, reparse refusal,
no-overwrite publication and data retention still require native Windows results.
The SystemRoot-based icacls path presumes a trusted owner process environment;
using the OS-reported system directory would make the fixed-tool intent clearer.

## Residual assumptions and useful regression controls

- Prefix and its parent components must be owner-controlled; the scripts are
  not a defense against a hostile same-UID process or attacker-writable ancestry.
- Unix ln -n avoids following a destination symlink but still treats a real
  destination directory as a directory. Existing destinations are prechecked and
  ANV installers are locked; do not overstate that as protection against arbitrary
  concurrent owner mutations. A native link-at-exact-name/no-replace helper is
  stronger if this race must be in scope.
- Separate filesystems under prefix/bin make hardlink publication fail closed;
  do not introduce a copy-to-final fallback that reopens R4.
- A publication/receipt failure may leave verified code for exact owner inspection.
  Retaining that state is safer than recursively deleting paths or overwriting
  an unrelated file.
- Unix chmod/set-mode checks and Windows attribute/DACL behavior are not
  interchangeable proof.
- Installer/uninstaller tests should keep unrelated raw originals and encrypted
  vault/keys under the prefix, prove tampered binary/receipt and final
  symlink/junction refusal, exercise spaces/special paths, and verify interrupted
  staging does not delete unknown data.
- Package-manager publication, artifact authenticity and platform-native package
  testing remain separate requirements. No external distribution is authorized.

## Disposition

R4 is remediated and actually verified on Linux for the exact input-mutation
control. Uninstall has a narrow, data-preserving deletion scope under its stated
prerequisites. No full-product, native-all-platform or final-code signoff is given.
