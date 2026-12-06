# Source-bound PTY development artifacts

Tested source:8d9f6d731e4240fd1277055c197652a2fa6609b0.
118-pty-artifacts.json indexes 15 downloaded ZIPs from one push: six native
reports/build pairs, their assembly, two normal backend bundles, four publication
shards and two PTY suites. No downloaded executable is run.

Producer/offline replay validate ZIP digests, internal checksums, exact Git source
archives, six native target/test observations, two empty-cache builds per target,
assembly/report/binary equality, Linux cross-filesystem controls, two backend
bundles, 32 publication and 16 PTY cases. The proof binds its verifier's source hash;
historical archive/protocol rules come from pinned Git source. Exact 15-role
membership is required. Independent evidence review 117 preserves corrected
schema/phase/order findings and meaningful conditional positive/negative controls.

Two extra empty-cache local Linux AMD64 builds from a clean `8d` checkout match
canonical candidate 862c2506030772b04c63deec73597a5c1d310fdb2f4f03f6e0fddc5db46d7114.
Other targets have repeated native builds on their CI host; this phase makes no
all-target independent cross-host reproduction claim. Historical eacea81 binary
parity is not required after production PTY code changed.

Download the 15 indexed ZIP IDs under their exact names, then run offline:

```sh
python3 harness/evidence/118-verify-artifacts.py ZIP_DIRECTORY
```

The clone must contain8d9f6d7 in history. No temporary PR object/network is
required; Python optimization refuses.
Standalone replay also passes from a fresh single-branch source8d clone with no
alternates, after copying only the new evidence bundle as untracked files. The
input metadata and final log are preserved; the first setup invocation failed
before starting the missing verifier and was corrected without changing source.

The later docs/evidence archive differs;
the 167 selected operative application/test/build/workflow/contract files remain
exact, digest 170f31b802f9d188ec3e4af12504d8e4f55bb45b302513cfad66f7803d06f73f.
The disabled next-phase proposal grants no runtime authority.

Read 117-native-pty-summary.md for outcomes and limits. Tested PTY development
bytes differ from packaged bytes; only nonzero-detach aborts are observed.
Candidate PTY acceptance and the full backend/online/platform/package contract
remain pending. Artifacts are development candidates, not an authorized release.
