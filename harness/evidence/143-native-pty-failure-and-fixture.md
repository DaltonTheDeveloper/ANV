# 143 native PTY failures and fixture correction

Goal ACTIVE; full cross-platform release BLOCKED, all 80 aggregate gates pending.
Same branch and draft PR #2. No merge, publication, external post or force push.

## Observed failures, not a diagnosed resize defect

At source `2c633c06752fd3d1ce045cde98321c38273c6a39`, all four actual native
Podman PTY jobs in [run47026793066](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47026793066)
failed. [Original ZIPs and verified API sizes/SHA256](143-native-pty-failures.json)
are retained alongside this report, including failed owner diagnostics.

| Native job | Actual result |
| --- | --- |
| AMD64 legacy | Guest raw TTY, confinement/architecture/stderr/READY and 24×80 observed; changed-size deadline failed |
| AMD64 signed | Same guest positives; changed-size deadline failed |
| ARM64 legacy | Same guest positives; changed-size deadline failed |
| ARM64 signed | Failed old authenticated-lifecycle prelude: fixture-administrative container DELETE transport result unknown, before PTY |

The three guest runs repeatedly reported 24×80 after the host requested 40×100.
The fixture started its ten-second observation timer as soon as it saw the initial
size. Initial size can already be present in the start request, before the owner
has completed its mandatory journaled resize and full native checks. The reports
had no active journal prefix, and the fixture immediately SIGKILLed the Go owner
on failure. Thus they do not distinguish slow control dispatch/validation from
an acknowledged control without the intended guest effect. False restoration
booleans after that forced kill do not diagnose the product restoration path.
No completed normal case, patch, cleanup, cancellation or PTY qualification is
claimed. The DELETE's exact transport cause and original ACK remain unknown;
later absence or another successful run cannot replace that ACK.

## Concrete correction

The PTY-only Go acceptance owner reports its private runtime-state directory on
protected stderr, outside the agent terminal, before Work. The root Python
fixture observes only bounded, root-private regular journal files via no-follow
handles in that directory. It captures raw metadata and hashes on failure, with
an explicit diagnostic-only/no-cleanup/no-resume label. It acquires no lease,
reads no source/key/vault/container path, and issues no provider/admin action.

A complete hash-linked prefix supplies *pacing hints*, not original successful
publication/ACK authority. The fixture waits for the first resize hint before
starting the initial guest-size observation timer, then changes host geometry,
waits for the second hint and separately requires the exact guest 40×100 marker.
The full Go owner's original receipt, exact exec/CID/Tty terminal proof, patch,
originals, restoration and normal product teardown checks still decide success.
Per-stage times show the latency; hints cannot manufacture guest effects.

On fixture failure, SIGTERM requests cancellation through the PTY-only Go test
context. The fixture gives the owner ten seconds to join, then forces only that
fixture process down if needed. It captures the prefix before cancellation and
after owner exit and measures restoration before its own repair. Failed runs
remain failed, with no patch/cleanup or full-cancellation qualification.

The existing 900s aggregate, 1000s outer process, 45min job and provider/control/
resource/cleanup deadlines remain unchanged. There is no unknown mutation retry,
new cleanup fallback, public Podman path, network/auth change or weaker predicate.
Post-failure handling has up to ten seconds for join plus two seconds for
diagnostic drain after refusal; this does not extend permitted Work or prove
complete cancellation cleanup. A closed typed HTTP diagnostic now distinguishes timeout, EOF/unexpected EOF,
guard refusal and dial/read/write without logging raw provider errors or changing
refusal classes. This may identify future prelude failures; it does not explain
historical ones.

## Validation and independent review

Local full Go1.27.4 race passes (guard 57.314s), vet exits 0 and all 32 Python
controls pass (4.093s; final post-review rerun 3.919s), including synthetic
partial/private/symlink diagnostic refusals and closed transport labels. These are not native provider evidence.
Both independent reviewers found a potential diagnostic-open versus successful
Go fixture directory-removal race. Live reads now run only in the two control-wait
stages, never normal completion. Post-exit restoration is sampled before any
fixture repair, including after a forced kill.
[Backend review](143-backend-review.md) and [security review](143-security-review.md)
record the exact final scope and hashes.
Native results for this correction are pending. Review is automated and scoped;
it is not independent native execution or certification. No gate is promoted.

## Reproduce and inspect

Use the same disposable native rootful prerequisite and runner setup as
`.github/workflows/podman-pty.yml`; never run against a personal provider profile.

```sh
python3 harness/podman_discovery.py amd64 podman-pty-out --managed-service --work-flow --work-shard pty-legacy
```

Run both `pty-legacy`/`pty-signed` and native `amd64`/`arm64`. Inspect the complete
protected owner report, stage times, failure-prefix labels and actual guest
transcript. All four jobs/two cases each remain required. Six finite/recovery
shards are separate requirements. Existing normal Docker proof remains bounded
and historical; source changes need fresh affected proof.

## Same-source CI and finite results

[Captured job statuses](143-142-job-results.json) show all six native core/build
jobs and assembly, both unit jobs/scans, isolation/artifacts/contract integrity,
both Docker PTY/reviewed-workspace jobs and both backend jobs passed. Three of
four publication shards passed; AMD64 exec failed the existing forward prelude
at finite command1 with generic guard refusal. The exact cause remains unknown.
Its [original ZIP](143-failed-publication-amd64-exec.zip) is109836bytes, API
SHA256 `6a88acff1725f0afbcc411ee2457ef06623396a5b489e58b1ba2774f1f895b20`.
Full-product-completion failed as required. No all-CI or new artifact-proof claim.

All six finite/recovery jobs at the same2c633c0source passed. The six API-digest-
verified original ZIPs retain16 full project cases and both actual fresh-process
unspent-seal cleanup-only recoveries. [Source-matched observations](143-finite-results.json)
include exact patch/resource/original assertions. This is implementation-author
inspection, not fresh independent artifact replay, full active cancellation,
public Podman, PTY or aggregate qualification. Earlier failing runs remain separate.

## What to speed up and what is left

The retained failed publication ZIP includes the actual 51.56s forward-test
CPU profile. Offline `go tool pprof -top -cum -symbolize=none` reports 50.84s
sampled CPU: 48.72s (95.83%, inclusive) in `currentServiceToolFingerprint`,
48.60s (95.59%, inclusive) in `streamServiceToolDigest`, and 41.56s (81.75%, flat)
in SHA-256 block processing. These overlapping inclusive costs must not be
added. [Profile output](143-forward-profile-top.txt) makes repeated tool validation
a measured optimization target; it does not prove the native refusal's cause,
wall-clock causality or that a cache would preserve the security contract. No
identity predicate, revalidation boundary or timeout has been weakened.

The immediate bottleneck is actual Podman PTY acceptance and prelude reliability.
Keep whole normal workflows together, use the existing four/six shards and full
required CI, and retain failed evidence. Profile before attributing latency to
hashing or VFS. Avoid another verifier, standalone model-only milestone or timeout
increase to obtain green checks. Actual exit0/exit7 PTY acceptance must precede
public admission and complete active-cancellation handling.

Full native/VM/WSL2 backend equivalence, portable trusted-app injection, explicit
dependency/network policy, separately limited real Codex/Claude/generic-agent
acceptance, final six packages/reproducibility/docs and final independent review
remain unfinished. Runner/account choices are deferred by the owner; no new
credential request is needed now. No reliable full-product completion date is
supported by current evidence.
