# PIDFS nonleader oracle repair — narrow independent review

Verdict: no confirmed blocker in the single changed test at manifestf7105fcbd9f1e4377a6e7f3171243af8c136fcb03d45853131cb3d988b9d9d92. Test SHA1c9d3a78d4fd6b6686efb44dde6542b636fcb5e9fec5460ed2c748598938502a. The other three approved sources retain exact476cd309 hashes; no production/profile/timeout/authority change is introduced.

The old required readiness of a PIDFD_THREAD for an exited group leader is not stable across supported newer kernels. Inspected cached Linuxv6.18 pidfs.c247–266 explicitly delays leader notification until remaining threads finish or exec. This does not relax the flags0 whole-process witness.

The replacement positive is an actually created nonleader pthread. Its fixed11-byte private TID record and separate release FD are bound to the original created TGID through exact procfs task/status fields. It must be alive/non-ready before release and genuinely pidfd-ready after its own exit. Main joins it before announcing the original worker readiness. Production capture rejects both this nonleader thread descriptor and the existing same-leader thread descriptor. Original leader-Z/process-live, nonparent ECHILD, full-group retirement, stale/mismatch refusals and compatibility facts remain required under the unchanged10s/15s budgets.

Reviewed the exact diff, fd3–6 geometry, bounded read/poll loops, original-child control/cleanup and cached primary source. Author's rootless authored-C result is retained as author evidence; this reviewer did not rerun C, native root, the production witness, provider/backend or historical artifacts. Fresh actual AMD/ARM jobs remain required; the two failed earlier jobs remain failures. Kernel-source nonreuse and cleanup authority remain false.

Snapshot/hash association: /workspace/scratch/anv-security-pidfs-nonleader-ftcdtulf. No source edits, commit or push by reviewer.
