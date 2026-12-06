# Independent review: phase 191 root integration

Final verdict: no scoped blocker remains. One bounded failure-observability regression was reproduced, corrected by the implementation owner, and independently rechecked. No sandbox admission, credential or cleanup-authority bypass was identified.

## Scope

The frozen five-path snapshot and source hashes are recorded in `anv191-root-integration-review-source.json` (baseline `17cf848097e90b88a7369c19ea1bca7a86a5f308`). Reviewed only the root workflow, new test registration, source closure, launcher and new launcher controls. The already assigned macOS, Windows and coherent five-file OpenSSH reviews were not replayed. OpenSSH worker interfaces and the existing public-input helper were read only as integration references, not claimed as independent reviews of those modules.

## Resolved concrete issue

The launcher reads the private root log through `bounded_file(log, 1<<20)` before it writes `owner-producer.json`. A size/type/stability/read refusal can therefore suppress the fixed public producer receipt. Two independent unprivileged controls mocked the root subprocess and wrote 1,048,577 synthetic bytes: a completed code-1 producer and `TimeoutExpired` both raised `AssertionError` before producing the public receipt. Neither wrote a capability-success summary or granted result/cleanup authority. Evidence: `/workspace/scratch/anv191-launcher-bound-control-x3ichkec/observations.json`.

The final launcher catches only OSError/AssertionError from the bounded log read, clears partial stages and writes a fixed producer receipt with diagnostic_available=false before failing. Completed producers get ROOT_DIAGNOSTIC_UNAVAILABLE_NO_QUALIFICATION; timeout/launch unknown classifications remain intact. It exits before child-receipt promotion or summary publication. No raw exception, stream or argv is added to public output. The new regression test covers completed code1 and timeout cases.

## Passing integration observations

- The actual image capability precedes the source-free ordinary-owner OpenSSH capability; both precede secret staging and the actual real workflow. The real job still requires the successful `online-policy` dependency.
- Preflight-only wins even when both dispatch flags are true. Secret staging and the real workflow both require explicit real mode, limited-account attestation, preflight-only false and default prior-step success. The designated secret is bound only to its staging step; earlier capability steps contain no secret environment reference.
- The native OpenSSH prerequisite step checks existing protected binaries/directories and only creates a fresh missing protected `/run/sshd`. It does not install SSH, modify a service/global configuration or default host keys. Exact account/listener/sudoers cleanup remains the separate reviewed fixture's responsibility.
- Capability-only launcher control flow reads only the immutable image identifier and public policy. Its root command has no auth-file/auth-SHA/attestation flags or provider-input metadata lookup. Real mode routes through the reviewed OpenSSH fixture rather than the earlier Go SSH fixture.
- Subordinate zero status is insufficient. The launcher requires an exact closed OpenSSH retirement receipt bound to the selected binary hash, no active/unknown/adopted children, and checked account/sudoers/worker-config removal. Capability success additionally requires the ready receipt bound to the retained owner profile SHA, image and policy hash.
- Source-free public capability metadata explicitly states no provider authentication, no model execution, no result/cleanup authority and no full-product completion. Actual developer acceptance requires every selected boolean outcome true. Raw root/driver streams remain private; public artifact upload is restricted to dedicated public directories.
- The verification workflow adds each new test module exactly once. Source closure adds the new runtime/probe/test inputs without removing prior entries or changing completion gates.

## Executed checks and limits

Only the new launcher module was run independently: three tests PASS in 0.006 seconds. Both YAML files parsed; exact step ordering, secret binding, 96 event/input/prior-status combinations and test registrations passed. The two synthetic oversized-log controls executed no subprocess, root, provider or model work. No native test, historical artifact validation, Mac/Windows test or existing OpenSSH test was replayed.

This review does not demonstrate an actual OpenSSH native positive or real coding agent/model execution. Those remain CI qualification work; the designated test-account prerequisite is separate. Full product gates remain unresolved.

## Final correction verification and freeze

The independent original reproductions were repeated only for the concrete changed path, plus a completed-code0 case. All three now produce the expected fixed public producer receipt, empty stages and false completion; copied synthetic child reports and capability/developer summaries remain absent. Actual result exit values are preserved (0/1/None), and the timeout retains its unknown-outcome classification. Root subprocesses were mocked; no sudo/root/provider/native work ran. Final control evidence: `/workspace/scratch/anv191-launcher-bound-fixed-aw_zfyms/observations.json`.

Only the launcher and its new regression test changed after the initial freeze. The other three reviewed files retain their initial hashes. Final source snapshots are retained under `/workspace/scratch/anv191-root-integration-review-pfqxp1ws/final`. No existing tests or YAML checks were replayed after this fix. The author's four-test result was reported separately; this final independent control did not represent it as a new full-suite run.
