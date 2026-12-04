# Independent review: phase 193 first owner-command refusal receipt

Verdict: no scoped blocker found in the frozen three-file delta. Source/control review only; no native diagnosis or online-agent acceptance is inferred.

Baseline HEAD: `392ae317cb1c05e750e56048f32f730195481c7e`. Frozen snapshot: `/workspace/scratch/anv193-owner-failure-review-vpjk8fi5`. Both checks of all three source hashes matched the author manifest.

The three existing owner setup/capability subprocess calls retain their exact arguments, cwd, environment, ordinary UID/GID, empty supplementary groups, DEVNULL input, capture setting, 30/180-second timeouts, descriptor closure and strict status/stderr/output-bound predicates. The refactoring records a failure before propagating the same refusal/exception. It adds no process, timer, provider read, guarded operation, cleanup or retry.

The retained file is created exclusively at one fixed output name before an independent finally/join error can obscure the initiating subprocess failure. Its fixed stages/outcomes describe refused exits, unexpected stderr, output bound, timeout or launch/join error. Only captured bytes within the original aggregate 1MiB threshold get lengths and SHA256 digests. Oversized/unavailable captures get nulls; timeout captures remain partial observations under an explicitly unknown outcome. No argv, path, stream, exception text or account/provider value is serialized. Result authority, cleanup authority, model execution and product completion are all false.

The outer launcher writes its fixed producer receipt first, then validates the failure file as a bounded stable single-link regular file with the exact field set, exact booleans, closed stage/outcome labels, consistent nullable status, bounded count/digest grammar and exact canonical bytes before publication. The canonical equality also rejects duplicate-key encodings and hidden raw values. It preserves the primary failure receipt before the existing producer/log/timeout rejection. A contradictory root zero status plus a command-failure receipt refuses qualification. No successful capability/developer summary or result/cleanup grant is added by this path. Unknown root/daemon state remains retained; existing join/account/config cleanup checks are unchanged.

The receipt covers these subprocess failures, not every later semantic validator or a diagnosis reconstructed from output hashes. A native current run is still needed to observe the initiating failure that the previous finally/join error masked.

Executed only the three newly added focused test groups: all PASS in 0.037 seconds. Controls cover refused exit, unexpected stderr, oversized capture, timeout, launch error, later finally masking, raw-secret/argv/path suppression, clean positive with no failure receipt, parent preservation through nonzero/timeout/log-bound rejection, contradictory zero and duplicate-key encoding refusal. They mock subprocesses and use owned temporary files; no root/daemon/provider/model/native command runs. The four unchanged launcher tests, historical evidence, Mac/Windows and existing OpenSSH suites were not replayed.

This change improves failure observability and does not qualify the actual source-free OpenSSH positive, real coding agent or full product.
