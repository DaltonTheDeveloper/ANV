# Current ticket status

| Ticket | Status | Remaining work |
| --- | --- | --- |
| CORE-001 | Strict import, encrypted private vault and names-only checks implemented/tested | Independent review; fix any findings |
| STAGE-001 | Restricted text snapshot/export and canonical public .anv implemented/tested | Review scope/path handling; broader file operations are unsupported |
| GUARD-001 | Real Linux guard matrix and positive controls pass | Independent review; macOS/online profiles remain unverified |
| AUTH-001 | Signed exact-plan approval, selected-key run, replay/cancellation/expiry implemented/tested | Independent authority/lifecycle review; host trust model must stay explicit |
| REVIEW-001 | BLOCKED: no independent reviewer assigned/run | Receiving Codex or another reviewer assesses code/evidence and records findings |
| RELEASE-001 | Reproducible four-target artifacts, checksums, CI, demo/docs/template/draft prepared | Review/remediation, refresh changed artifacts, final justified gate decision |

Earlier priority labels are historical implementation gaps, not assertions of
an independently confirmed unresolved high-severity vulnerability. Consult
HANDOFF.md, harness/RISK_LOG.md and the exact evidence before changing the gate.
