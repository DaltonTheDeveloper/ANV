# Developer workflow review brief

Same `feat/anv-v0.1-verification`, draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
Full MIT cross-platform v0.1 release BLOCKED; goal active. The full80-gate
[contract](../../harness/COMPLETION_CONTRACT.json) has not been reduced.

## Judge these outcomes

| Developer outcome | Current result |
| --- | --- |
| Install ANV as an ordinary owner | Actual workflow preparation passes on Linux/macOS, both architectures; Windows native protected-directory creation passes, then installer fails |
| Import dotenv and retain its original | Actual workflow migration/retention passes on Linux/macOS, both architectures |
| Stage signed public files outside private stores | Actual workflow preparation passes on Linux/macOS, both architectures |
| Launch real Codex through admitted shared isolation | Actual isolation and Codex image bootstrap pass; real model blocked by unavailable test secret |
| Edit and test the app, then verify returned changes | Driver implemented; fresh offline guarded retest required |
| Project credentials inaccessible to agent/processes | Actual Linux native positive/negative controls pass; full matrix pending |
| macOS/Windows same owner workflow | Mac owner preparation passes both architectures; Windows passes tools but later setup fails; native correction pending |
| Complete interactive terminals, installation/recovery, remaining profiles | Required unfinished product work |

Do not call a mock, prepared fixture, readable receipt or root-only local
demonstration a complete ordinary-developer online workflow. The first live run
uses a real pinned Codex and a normal owner connected to the trusted root worker.
CI now exercises actual restricted OpenSSH before provider-key staging; VM
deployment remains unfinished. Model code/tests never execute on the host.

## Current acceptance blockers

Source b4d9297 passes the actual Codex image and native online policy. Actual
OpenSSH authentication/forced root-worker capability is reached with callback1,
then owned service join fails. The callback grants no cleanup/result authority;
next source adds closed failure-stage/process-count diagnostics. No provider or
model request is sent in credential-free mode.

All six native core suites pass; Linux native jobs pass completely. Windows
protected-directory creation passes, then PowerShell7 installer exits1 quickly;
new closed installer-stage diagnostics await native qualification. Mac ARM fresh
private-group/no-sudo checks pass; its next PermissionError concerns evidence-path
traversal. Matching output/upload paths now use unique /private/tmp output.
Both Mac package steps fail; only ARM payload is inspected here.

The actual model/application workflow has not run. The last real-mode check found
the designated Actions test secret unavailable. Account availability is separate
from remaining implementation; diagnostics and a corrected fixture are not
completed product gates. [Exact results](../../harness/evidence/192-current-functional-results.json)
and [repairs/remaining work](../../harness/evidence/192-workflow-failures-and-repairs.md).

## Latest implementation and review

[Workflow instructions](../ONLINE_CODING.md) and
[current evidence/reviews](../../harness/evidence/186-developer-workflow.md).
Guard, CLI, remote transport, agent image/driver, native attack controls and macOS
diagnosis were implemented in parallel after the owner's priority reset. Full
local race/vet pass after a test-only Podman handshake-latch correction. Original
failed race output is retained; its exact runtime schedule is not invented.

The network policy is explicit public IPv4:TCP tuples, not CDN-domain identity.
No proxy, host/source/home/socket/vault mount or inherited project env is added.
Provider auth is separately limited and intentionally agent-readable; never
promise universal secrecy of its transformed output. Project credentials are
excluded entirely. Online result/cleanup has separate authority; old offline
journals are not repurposed. Uncertain states refuse and remain for inspection.

Known review findings fixed: nonexclusive nft creation, bridge identity/teardown,
generic wrapper accidentally requiring the synthetic fixture, auth/task bound
drift, optimized Python fabricated positives, unsafe timeout reporting, and the
preexisting synthetic PTY latch race. Read exact scoped reports before assigning
a cause; the withdrawn host-netns concern is not a demonstrated defect.

## Keep implementation and external prerequisites separate

Implementation still required includes full interactive online PTY/cancellation/
recovery, dependency installation, other agents/backends, trusted application env
injection/faults and final packages/repro/attack matrix. Actual native results can
reveal more implementation defects; fix those instead of relabeling blockers.

External: owner-designated spending-limited test credential in Actions secret
ANV_TEST_OPENAI_API_KEY; funded model access/connectivity; actual macOS/Windows/
ARM64/WSL2 runners with a reachable pinned Linux worker; actual desktop VM/no-share
hardware/configuration. Do not reuse internal runtime or project credentials.
The current macOS evidence-path correction needs only the existing hosted Mac
runner/cache/admin prerequisites. Group/no-sudo checks passed in the inspected
ARM receipt; later package/network controls have not run in that attempt.

## Speed up useful work

Run the real developer scenario and act on its first exact failed phase. Reuse
verified components and current source evidence. Avoid replaying unchanged
historical archives, more isolated unused primitives, duplicate baseline CI on
the dedicated real-test dispatch, and status-only commits. Automatic PR CI keeps
the full existing baseline; actual-provider execution is opt-in and depends on
the native isolation job. Never waive a failing gate or merge/publish.

Historical detail remains in Git history and the linked handoff; this brief is
deliberately current. No defensible full-product completion date is established.
