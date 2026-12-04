# Narrow online acceptance gating addendum

Read-only follow-up to the seven-root-path review (report SHA256 `53279690f3784044b39b64e705ce9ac224deee30560b7e992871fd426baf1d53`). Reviewed only the two changed files in the adjacent manifest. The other five previously reviewed paths remain byte-identical.

**Verdict:** no remaining concrete blocker in this gating delta. The real-codex job now depends on successful online-policy completion in addition to explicit workflow_dispatch and both owner attestation inputs. It cannot use its dedicated test-key staging/model step before the preceding isolation job succeeds; no secret was added to the policy job or PR execution.

The policy shell now compiles the existing remotework test binary and invokes the two exact named root-online/legacy-canonical tests with an empty environment plus fixed PATH and ANV_REQUIRE_ROOT_PROTOCOL=1 before the actual kernel policy test. The shell retains set -e, so a failed test process prevents later execution. The root-only online test fails instead of skipping under the mandatory flag, and its named marker plus the exact legacy test PASS line are required. No marker-only substitute for the successful process is introduced.

The new uploaded root-online-protocol.log comes only from those synthetic protocol fixtures, before any real credential/model operation. Existing raw-model private-log and public-metadata handling are unchanged. Reused fixed SSH peer/protocol controls do not become OpenSSH, VM/no-share or real provider acceptance through this gate.

Actual check: `bash -n harness/online_policy_acceptance.sh` PASS. Source delta, exact selected test definitions/mandatory flag/marker behavior and workflow dependency were inspected. No test root/daemon/kernel/provider call, native execution, credentials, application execution or historical artifact replay occurred. Fresh actual policy/model job results remain pending.
