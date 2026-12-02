# Opt-in private Docker workspace journals

Full product remains BLOCKED; all80 mandatory cells remain pending. The new
state prefix is available only for work/project-work. It does not admit Podman,
VM transports or secret-bearing trusted-run recovery. No project data, argv,
values or auth enters a journal. Scope/fault limits: docs/design/RECOVERY.md.

Actual local Linux amd64 Go1.27.4 tests passed:

```sh
make verify
python3 -m unittest discover -s harness -p test_completion.py
python3 -m py_compile harness/workspace_recovery.py
bash -n harness/workspace.sh
ANV_TEST_WORK_IMAGE=sha256:4502140330cc1b4ae9389102c95724fa738abbab58e8afadbc68459095ade5d2 \
  go test -race ./internal/guard -run '^TestRealDockerWorkspaceRecovery$' -count=1 -v
```

The actual Docker test passed nine cases: constrained stopped-container/owned
tmpfs recovery and repeated absence; active lease refusal; changed engine,
label, image, known CID and volume-path refusals; observed-container recovery
after lost create acknowledgement; and unresolved/no-observable-container
refusal preserving volume and records. All data/image inputs were synthetic
public fixtures. No project source or credential was supplied. Recorded log:
037-journal-real-docker.log. No agent process starts in that test.

Primitive tests use actual local private files and native locks, including an
actual child process forced to die before lease reacquisition. Canonical,
create-only, corrupt/unknown/trailing/oversized/root/lease identity and marker
refusals pass. Linux does not attest Windows LockFileEx or Darwin behavior.

Local Docker still lacks the freezer. Full journaled workspace edit/test/patch,
actual CLI SIGKILL orphan/paused recovery, six-native lock tests, independent
final review and exact-source CI acceptance are pending at this checkpoint.
The hosted harness requires those real positive controls; no bypass is added.
Early read-only primitive review038 is distinct from final implementation review.

## Follow-up

Final scoped review039 verified C9/C10 Low fixes. Exact-source d2938d9 hosted
Docker SIGKILL/paused recovery, journaled edit/test/patch, all6uncached native
state/lease/CLI/core jobs and two independent assemblies pass; evidence040.
Eight ZIPs, clean native pairs, exact source and cross-host6binary equality were
downloaded and verified locally in041. Full80-gate product remains BLOCKED.
