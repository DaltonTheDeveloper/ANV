# Optional application-role installer review

Verdict: no confirmed blocker in the frozen three-file delta. Native application-role installation and selected-value execution remain unqualified.

Frozen hashes match /workspace/scratch/anv211-application-role-installer-freeze.json:
- packaging/install-worker.py: 308703c83e079270cd544d81b66faa44c638a1c0aca26bd0f6815c7c50ff6fea
- packaging/test_install_worker.py: 50252a97594078252665b2886aa3efa394d2cb42aa4c038aa2c2e96c7b7dba7c
- docs/WORKER_INSTALL.md: 253fbfea4f019df48c8b48bcafde41d515ea018e57c5c5433325fc520c01feb7

The role selector is closed and process-local, selected before preflight. Application binary/state, configuration, SSH forced command, account, sudo route, service, checkpoint and result kind are separate. The application config binds only public authority, image/manifest and sorted explicit data-name allowlist; the names match applicationapproval.DataKey/NamesValid runtime exclusions. Online policy is refused for this role. Authority bytes are bounded/exact/hash-pinned and resampled with original native identity before activation. Description canonicality binds current machine/boot/architecture/worker/config/image/manifest/authority/data names. Existing protected directories/files, CreateNew custody, account checks, systemd unit/drop-in inventory, exact FragmentPath/resolved DropInPaths, and retention behavior are shared rather than bypassed.

Independent comparison with HEAD confirmed identical coding forced_entry, sudoers_text, sshd_text and unit_text bytes. Plain coding config field order/bytes and description conditions remain unchanged in the inspected delta. Extended dash-prefix collision coverage retains the coding prefix and includes the application role's extra prefix.

Current focused suite: python3 packaging/test_install_worker.py -q: 20 groups PASS 0.306s, including both-role nonroot no-input/no-admin control. No root installation, provider, model, private credential or application execution was performed. This is source/control review, not native acceptance or aggregate completion.

## Composition addendum before native dispatch

A concrete cross-package integration blocker was found after tracing the actual SSH client's session.Start call: installer configure_role(application) requires SSH_ORIGINAL_COMMAND `/usr/local/libexec/anv trusted-app-worker /etc/anv-application/worker.json`, while current trustedapplication.WorkerCommand omitted the `/usr/local/libexec/anv ` prefix. The installed service would therefore refuse every client request before Ready. Root/backend were notified; no installer source or boundary was relaxed. Backend must align the new fixed role-specific request constant before native application acceptance. The frozen installer3 checks above remain scoped, but the composed workflow is blocked until this mismatch is fixed.
