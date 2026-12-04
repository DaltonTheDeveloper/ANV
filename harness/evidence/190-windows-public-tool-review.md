# Bounded Windows public-tool file-policy review

Frozen two sources in adjacent manifest; snapshot `/workspace/scratch/anv-security-win-public-tool-v3gn3bjy`. Read-only review and inert cross-platform controls; no Win32, native Windows, provider, credential, account or elevated operations.

**Verdict:** no scoped blocker. The read-only multi-link exception is restricted to the exact OS PowerShell and default system-drive Program Files Git paths derived from the native Windows directory, with fixed-drive/canonical/no-reparse-parent checks. Custom tool paths retain the prior single-link policy. Private owner/provider/worker inputs and output paths still use the separate strict opening API; requesting write/exclusive public-tool access refuses. Disk type, information availability, reparse, directory and zero-link refusals remain.

Failure metadata contains closed role/reason labels and bounded numeric attributes/link/error observations only; it cannot include paths or file contents. OS/administrator installation provenance remains an explicit deployment assumption, not DACL/Authenticode attestation or arbitrary executable trust. The earlier combined native predicate failure does not prove that link count was its cause; fresh native diagnostics and retest are still required.

Actual isolated command ran only the two new public-tool numeric/path/read-only test groups. PASS2 in0.002s: ordinary public multi-link acceptance, private/non-disk/reparse/directory/error refusals, exact known-path classification and write refusal. Log `public-tool-controls.log`. No native repair or platform success is claimed; no full-suite replay or unrelated driver/CLI audit is included.
