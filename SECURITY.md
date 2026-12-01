# Security status

ANV is experimental and has no completed independent security review. Do not use
real credentials while RELEASE_GATE.json is BLOCKED. Use synthetic reproducers
for reports; never attach credentials, vault unlock keys or signing keys.

The guarded agent boundary assumes a trusted owner host, Docker daemon and
reviewed image. An unrestricted host agent, same-UID hostile host process or
compromised daemon can bypass it. Read docs/design/THREAT_MODEL.md before use.
Secrets exist in process memory; Go does not guarantee complete secure erasure.
Docker administrators can inspect trusted container environment during its life.
No public security-reporting email address or response SLA is currently defined.
