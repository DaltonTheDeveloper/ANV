# Bounded backend evidence review (117)

Reviewed source: `8d9f6d731e4240fd1277055c197652a2fa6609b0`; read-only review of two original hosted PTY ZIPs and the uncommitted 118 artifact verifier. No shared edits, provider calls, downloaded executable execution, or full fifteen-artifact producer/replay execution by this reviewer. Exact source/evidence/control hashes are in `anv-backend-pty-evidence-hashes-8d9f6d7.json` beside this report.

## Observed results

Both ZIP digests match the local download index. The final extracted `pty_report` accepts both original reports: amd64 artifact 15636451777 and arm64 artifact 15635815822, run 46933264095. Each has eight cases; all sixteen record original terminal restoration and exact resource-set restoration. Successful legacy/signed edits include exact patches and independently checked manual application bytes; the signed case actually enables runtime state. Both detach cases return client status 1 and export no patch. The link/oversize refusals match their distinct output-validation/output-copy phases.

The tested PTY development binaries are `ace73d66b554ea0184f3bf2df2e7fc8538708e52c28e29b236b59d9e36c422ed` (amd64) and `300650c05b2c326acae996c49a3c20b1cf1ebb568f18be7fdc91c7230b88ed1b` (arm64). Their build recipe differs from the packaged native candidate; byte equivalence is not established or claimed.

## Findings and independently checked fixes

The initial validator accepted seven invalid report shapes: contradictory pipe failure; boolean/float resize counts; float exit status; integer projection/runtime flags; wrong per-case action; and unsafe-export negatives replaced with an earlier terminal refusal. Preserved initial controls reproduce all seven. Final checks reject these, require strict observer counters/indexes, and reject restoration, cleanup, architecture, qualification, case/control-presence and guest-status overclaims.

A separate counterfactual exposed a conditional zero-detach gap: an existing preflight pause before the target execution could stand in for an export freeze. The final 118 validator now requires the exact pinned action `exec_start: /probe work-pty`, matching ExecID, then a later pause, then the exact exec_die. A meaningful synthetic zero-status snapshot with that ordering passes; the preflight-only version fails. This is parser coverage only. The unchanged 8d production harness still has the weaker, unexercised zero-detach conditional check; fix it before any future native zero-detach snapshot qualification. The two actual abort outcomes are unaffected.

## Verification and scope

Commands: `python3 anv-backend-pty-evidence-initial-controls-8d9f6d7.py` and `python3 anv-backend-pty-evidence-final-controls-8d9f6d7.py`, executed from scratch; both exit 0, logs preserved. Final controls cover 25 malformed/conditional/artifact-cardinality cases with all expected outcomes, plus both original reports. The final verifier compiles. Initial/final verifier copies and a counterfactual report are preserved.

Static review of the 118 scaffold finds an exact fifteen-role/unique-ID set: one candidate, six native targets, two backends, four publication shards (32 cases), and two PTY reports (16 cases), each bound to its designated push run/source. Missing/duplicate/substituted roles fail the extracted checks. Native sum membership, both clean build outputs, provenance/report linkage, required Linux terminal/cross-filesystem controls and source archives are checked. Verifier record/replay binds its own script hash. This is one push with six native build pairs, not independent all-target cross-host/cross-run reproduction. The inherited lifecycle JSON has no own source field; attribution remains through its verified same-job ZIP. Whole-artifact producer/replay completion is the parent's separate evidence, not this review's execution result.

No remaining confirmed blocker was found within the final scoped validator checks. Full-product, guest-completion, portable zero-detach snapshot, Podman admission/recovery/barrier, VM/WSL2 and online-agent qualification remain outside this evidence. Final reviewed 118 SHA-256: `c22ab9545781cd70f8b9a509407bef4ffc5b2fabe73e583a426176486f4b05ac`.
