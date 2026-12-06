# Failure-only trusted-application harness diagnostics review

Verdict: no confirmed scoped blocker at frozen harness2 manifest c4e091de82d170c15eb7d3fe3b2734a90b2568769095c06996ac9518b0ff5b53. This is only the new parser/optional receipt propagation delta; it neither reopens prior harness/image/Node reviews nor qualifies actual application execution.

Exact owned source hashes:

- harness/trusted_application_acceptance.py: c787399540160868bc21dde6bc75274ca879952e42f9a0c48632b6b8d1a17a4e
- harness/test_trusted_application_acceptance.py: 84299db2fad37a931b81bf3207751f7b5cee6ef467efe50ee9e7a5b294a373f1

The packet snapshot f0320705e1011a33f296e13bee6f9fbff09a1d9dbcb33b672fdbb6b548858602 matches the current producer interface: fixed owner prefix/kind, exact ordered fields kind/client_stage/stderr_seen/worker_stage/guard_stage, 32 client/28 worker/82 guard codes and unavailable sentinel. Literal lists were independently compared both to the packet and the corresponding new Go producer enum/JSON-tag declarations; production failure control flow is a separate reviewer scope.

Recognition requires an actual int exit 1, empty captured stdout, exact complete canonical owner record bounded to 512 bytes including prefix/LF, followed by the unchanged full generic refusal suffix. Duplicate keys, wrong domains/keys/types/enums/order, escaped alternate canonical spellings, invalid UTF-8/JSON, partial records, extra content and oversized records produce no hint. stderr_seen is strictly bool. No field relationship is interpreted as proof that an action happened. The bytes are an optional shape-matched failure observation, not exclusive emitter identity, causal proof, Ready, delivery, app result or cleanup authority.

Propagation occurs only after all existing stream sensitive scans. Public metadata receives a newly constructed fixed-field object, never the raw prefix/record/error text. Captures remain unpersisted, bounded and otherwise unchanged. A valid recognized hint still leaves the command exit 1 and qualification_pass=false, and fails zero/status checks. The exact success 0/known-false 2 fixed footer plus empty-stderr oracles are unchanged; a diagnostic cannot qualify either case.

AST comparison with the previously reviewed final-umask source confirms all old functions, other Acceptance methods and the existing 13-control class unchanged. Only the new constants/helper, two command metadata lines and five diagnostic tests were added. Old runtime commands, resources, timeouts, scans, authority flags and qualification logic receive no delta. No live source edits were made by the reviewer.

Independent validation on exact copied source: only RefusalHintControls ran (5 NEW groups, PASS in 0.006s), with no baseline replay. A further 269 contrasts covered every incomplete prefix/suffix cut, key escaping, private-looking unknown code, NaN boolean, extra NUL/space, nonempty/success/false stdout, and failed-command publication. A valid hint could not promote a failed zero command; its failed receipt retained exit 1/qualification=false and contained neither raw prefix nor generic body. Existing scan-before-hint canary controls passed. No native/root/container/application/SDK/provider/model operation or dispatch occurred, and source 663 failed receipt/ZIP were untouched.

Review manifest source-hashes.json SHA-256 64ff7b80a232474bf5844eb68ada6d380f2f472e6fdec5fc49e6f7ec5cf40bda. Exact copies and static parity result are adjacent. Producer file hashes are point-in-time interface associations, not a substitute for final backend/CLI freeze and independent review. Future unknown codes must remain unpropagated. Actual native refusal diagnosis and the original full application acceptance remain pending; no original failure cause or product fix is established here.
