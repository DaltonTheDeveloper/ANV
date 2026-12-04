# Dedicated installer-only workflow routing review

Reviewed source: `.github/workflows/reviewed-workspace.yml`
SHA256: `1edf5c8ef2ce07783e3bac3619be183388fb5dc5d638925531c6336f3477df8b`

No scoped YAML-routing blocker found. This review inspected the working diff, routing conditions, role arguments and upload selection; it performed no native run, installer/driver implementation review or external cancellation.

- The new boolean input defaults false and the new job is dispatch-only. Selecting worker-only overrides every real/preflight/attestation flag combination: the installer job runs independently of the skipped online-policy job; real-codex, reviewed and remote jobs are excluded.
- PR, main push and default/full dispatch retain their existing eligibility and existing step bodies in the reviewed delta. Real authentication remains inside the explicitly excluded dispatch-real job. The worker job has no provider-secret environment or model-job route.
- `sudo env -i` starts the privileged fixture. UID/GID substitutions execute in the caller shell before sudo and pass the ordinary runner identity explicitly. Actual fixture-root setup and non-root owner execution remain the driver/installer review's responsibility; YAML is not implementation or native acceptance proof.
- Upload selects exactly `/var/lib/anv-worker-installer-acceptance-public/public-installer-acceptance.json`. It does not recursively select the administrator/owner sibling directories. The driver must separately guarantee a regular nonsymlink leaf and a closed public schema; upload selection alone cannot prove its contents.

The narrow manual mode does not qualify skipped online-policy/model/full-product cases. Existing scheduling, permissions and qualification predicates remain outside this change. No source files were edited by this reviewer.

## OpenSSH prerequisite addendum

The only added worker-job step was rechecked. Before creation it uses lstat to require `/run` to be a root-owned nonsymlink directory without group/other write permission. It creates `/run/sshd` only when lexists is false, requesting 0755, and then requires the leaf to be a root-owned nonsymlink directory without group/other write permission. Existing unsafe state refuses. There is no chmod, chown, unlink, deletion, permission repair or adoption of an unsafe existing entry; no service is started by this step. Fixed absolute sudo/env/Python paths and a cleared environment are used.

Routing, owner/admin role arguments and exact single-public-JSON upload selection are unchanged. No native directory operation, baseline rerun or installer/driver implementation verdict was performed for this addendum. It supersedes the earlier workflow-only snapshot `69a331af41aa26aa21e7832b4f8a0403704e9e45a8890eb0307129370d3c6845`.
