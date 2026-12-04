# Developer workflow review brief

Same `feat/anv-v0.1-verification`, draft [PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2).
Full MIT cross-platform v0.1 release BLOCKED; goal active. The full80-gate
[contract](../../harness/COMPLETION_CONTRACT.json) has not been reduced.

## Judge these outcomes

| Developer outcome | Current result |
| --- | --- |
| Install ANV as an ordinary owner | Actual workflow preparation passes on Linux/macOS, both architectures; Windows tool check refuses |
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
CI reuses the existing fixed-command SSH peer; OpenSSH/VM deployment has separate
acceptance. Model code/tests never execute on the host.

## Current acceptance blocker

Source17cf848 passes source-free actual Codex image bootstrap in2.87s and all six
native core suites, including provider-key import. Owner install/import/staging
passes on Linux/macOS, both architectures. The actual model/application workflow
has not run: the designated Actions secret is unavailable.

Windows passes tools then fails in its directory/installer setup; current source
uses native protected creation and PowerShell7. Homebrew reaches actual Python
kernel checks and24 controls, then rejects staff; a fresh private group replaces
that fixture choice while preserving every security check. Both native fixes and
the newly implemented actual restricted OpenSSH route require current acceptance.
[Current results](../../harness/evidence/191-current-functional-results.json) and
[implementation/reviews](../../harness/evidence/191-real-ssh-and-native-setup.md).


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
The current macOS fixture correction needs only the existing hosted Mac runner/
cache/admin prerequisites; its current supplementary IDs are known, but their native names/roles still need observation before any qualification.

## Speed up useful work

Run the real developer scenario and act on its first exact failed phase. Reuse
verified components and current source evidence. Avoid replaying unchanged
historical archives, more isolated unused primitives, duplicate baseline CI on
the dedicated real-test dispatch, and status-only commits. Automatic PR CI keeps
the full existing baseline; actual-provider execution is opt-in and depends on
the native isolation job. Never waive a failing gate or merge/publish.

Historical detail remains in Git history and the linked handoff; this brief is
deliberately current. No defensible full-product completion date is established.
