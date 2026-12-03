# ANV current status

Updated 2026-12-03, phase 174. Goal ACTIVE; full cross-platform v0.1 BLOCKED.
All 80 aggregate completion gates remain pending. Same branch and draft PR #2;
no merge or publication authorized.

Both actual source76b650 Windows AMD64/ARM64 native logs pass aligned stream
queries, private/read-only publication, binary-copy and ADS refusal controls.
The only Go failures are the two pinned-directory rename fixtures. Packaged CLI
cases have not run. The fixture correction requires unchanged custody, explicit
close, closed-authority refusal and quiescent rename success for Windows error32;
other targets still require live replacement refusal. Production code unchanged.

Local full race/vet pass; Windows test cross-compilation is not execution.
Refreshed six-native acceptance remains pending. [Evidence](../../harness/evidence/174-native-bundle-rename-controls.md).
Native application approval, launch and credential delivery remain unsupported.

Next: finish six-native bundle acceptance, then common Docker/Podman native/VM/
WSL2 owner workflow, cancellation/recovery and explicit online policy/separate
limited agent auth. Full native faults, attack matrix, six final packages,
reproducibility and final review remain mandatory. Runner/account choices are
deferred; no full-product completion date is defensible yet.

Read [progress](../../PROGRESS.md), [review brief](PROGRESS_AUDIT.md),
[handoff](../../HANDOFF.md), [release gate](../../RELEASE_GATE.json), and the
[mandatory completion contract](../../harness/COMPLETION_CONTRACT.json).
