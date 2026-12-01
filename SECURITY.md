# Security status

ANV has completed a separate automated implementation review for its documented
Linux/offline subset; see harness/evidence/013-independent-review.md. This is not
a human audit or production certification. Use synthetic evaluation data and reproducers
for reports; never attach credentials, vault unlock keys or signing keys.

The guarded agent boundary assumes a trusted owner host, Docker daemon and
reviewed image. An unrestricted host agent, same-UID hostile host process or
compromised daemon can bypass it. Read docs/design/THREAT_MODEL.md before use.
Secrets exist in process memory; Go does not guarantee complete secure erasure.
Docker administrators can inspect trusted container environment during its life.
No public security-reporting email address or response SLA is currently defined.

Expiry requires a responsive owner-side supervisor and daemon. Uncatchable kill,
supervisor suspension/crash or daemon/host failure can leave a trusted program
and selected environment behind; see docs/design/OWNER.md for recovery.
