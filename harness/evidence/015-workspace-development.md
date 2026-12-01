# Resumed coding-workspace development — 2026-12-01

Pulled latest verification branch before editing (bbc7d06). Read completed
independent review 013 and fixes R1/R2; they remain preserved. Review evidence
013–014 applies to that baseline, not the new workspace transport/profile.

Implemented candidate: validated snapshot loading and in-memory patching;
`anv work SNAPSHOT DIGEST IMAGE NEW_PATCH /program [args...]`; fixed private
128 MiB executable nosuid/nodev tmpfs at /work, no host source/home/secret/socket
mount, non-root archive intake, streamed coding-program input/output, freezer
preflight and export snapshot, bounded archive/output validation and cleanup.
Trusted-run never enables the writable workspace profile or receives AI source.

Local Go 1.27.4 make verify: PASS (race tests, vet, build). New adversarial tests
cover archive path/type/link/extra-entry/oversize/trailing-byte rejection, bounded
Docker stdout capture (including io.Copy optimization), immutable snapshot views
and exact selected edit sets. Existing stage patch interoperability still passes.

Local make verify-isolation: existing real rootless guard/trusted/signals matrix
passed. Workspace portion failed closed before source intake on freezer preflight.
Exact runtime diagnostic from an isolated synthetic helper:
Docker 29.9.2 rootless: OCI runtime pause failed; freezer not supported;
openat2 /sys/fs/cgroup/<transaction>/cgroup.freeze: no such file or directory.
No local supported workspace success is claimed. Legitimate hosted Linux CI must
run the new actual edit/test/export, adversarial and cancellation harness.

Earlier development attempts exposed direct Docker archive-copy refusal into
read-only root and fixture executable/directory/noexec issues. Source intake now
runs as UID 65534 inside private tmpfs, public fixture tools have explicit modes,
and only scratch /work permits compiled-test execution. Root stays read-only,
capabilities/network/host mounts are not relaxed. No live-copy/freezer bypass.

All fixtures, prompts, credentials and authorities are synthetic. Host originals
were retained. No merge, publication, named online profile or macOS guard claim.
