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

## Transport correction after initial hosted attempt

Initial hosted run 46718674870 passed Linux/macOS unit and baseline isolation,
but failed the new workspace capture path. Docker archive APIs cannot retrieve
container-private tmpfs data. That unsupported path was not counted as success.

The revised profile creates a random, labelled Docker-managed local-driver tmpfs
volume with exact fixed options and no-copy mount at /work. It is memory-backed
and bounded, not a disk volume or host repository bind. Both volume metadata and
container mount identity are checked; trusted-run still permits zero mounts.
This permits daemon-side archive reads while the coding container stays frozen,
without a live-export or read-only-root bypass. Additional proof is pending CI.

The fixture now also runs the owner-facing streamed shell/sed/Go demo using
public OS tools and the verified Go distribution, not a simulated model or a
named online agent. All source/prompts/credentials remain synthetic.

## Resolution

Hosted run 46721407961 at 44f6f90 passed the revised memory-volume transport,
actual memory filesystem type/size, edit/test/patch, adversarial output, CLI
signals, volume cleanup and streamed shell/Go demo. This resolves the pending
acceptance above; local freezer refusal remains an explicit runtime limit.
Evidence 016 records acceptance and 017 records refreshed artifacts.
