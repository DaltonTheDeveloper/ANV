# ANV resumed product work

The owner resumed the original goal on the existing verification branch/PR #2.
Independent review 013 is complete and both fixes are preserved. Do not reopen
the old reviewer-assignment blocker. Do not merge or publish without authorization.

Current priority: a useful sandboxed coding/edit/test/patch workflow, implemented
as `anv work`; see docs/design/WORKSPACE.md. Product acceptance and refreshed
artifacts are in progress. The reviewed baseline remains READY_EXPERIMENTAL for
its recorded subset; new code is not silently covered by that review.

Local Docker can run the baseline guard but lacks cgroup freezing. Workspace
requires freezing and fails closed before edits here. Use real hosted Linux
acceptance, not a weakened local fallback or mocked result. Keep unsupported
online profiles/macOS guard explicit. See harness/STATE.json and RELEASE_GATE.json.

## Previous reviewed-candidate handoff (historical)

# ANV reviewed candidate status

**READY_EXPERIMENTAL for the documented Linux/offline subset.** Independent
automated implementation review is complete. No critical/high finding was
identified in that boundary. This is for synthetic evaluation, not production
certification or a completed general host-agent integration.

Use existing branch `feat/anv-v0.1-verification` and draft
[PR #2](https://github.com/DaltonTheDeveloper/ANV/pull/2). Main is the earlier
baseline. Preserve the branch/PR; do not merge or publish without owner authorization.

## Current sources and evidence

- Reviewed starting commit: f4542198e886093b43ce01d9cf1a335d07621648.
- Final application/artifact source: 281986e7295972e5fb14badbfd5ba8766e57af3e.
  Later report/state changes do not change application code.
- [Final report](docs/control/FINAL_REPORT.md).
- [Independent automated review and reproductions](harness/evidence/013-independent-review.md).
- [Artifact provenance](harness/evidence/014-reviewed-candidate.json) and
  [checksums](harness/evidence/014-reviewed-artifacts.sha256).
- [Passing hosted Linux/macOS verification, real containers and artifacts](https://github.com/DaltonTheDeveloper/ANV/actions/runs/46710211429).

## Findings fixed by the receiving reviewer

1. Medium: ordinary CLI termination bypassed deferred cleanup. The actual
   baseline executable left a synthetic selected-secret container running beyond
   signed expiry. SIGINT/SIGTERM/SIGHUP now cancel the runtime and permit bounded
   cleanup. Real before/after controls pass; non-secret guard shutdown also passes.
2. Low: initial vault creation omitted directory synchronization. Import now
   uses the existing create-only file-and-directory flush helper. Existing
   native/hosted storage checks pass; no physical power-loss proof is claimed.

Both were fixed and verified by the receiving automated reviewer, independent
of the original implementation author. This is not an external human audit or
a further independent review of the receiving reviewer's changes.

## Limits that remain

The untrusted program must remain inside the guard. Retained original .env files
are still readable to an unrestricted owner-host agent. Only immutable reviewed
Linux images, offline execution and selected existing text patches are supported.
Named online agents, macOS guard, interactive editing, general patch operations
and key recovery remain unsupported or unverified.

Expiry is supervised by the live host-side ANV process, not independently by
Docker. Uncatchable kill, supervisor suspension/crash, host/daemon failure and
delayed create completion can leave containers and selected environment behind.
See docs/design/OWNER.md for transaction-specific owner recovery. Host/daemon/
reviewed image trust, side channels, memory erasure and provenance limits remain.

## History and next owner action

The [original handoff at f454219](https://github.com/DaltonTheDeveloper/ANV/blob/f4542198e886093b43ce01d9cf1a335d07621648/HANDOFF.md)
records the earlier unassigned-review blocker, delayed commits, resolved push
access failure, malformed tool calls and undiagnosed policy notices. Historical
evidence 001–012 is preserved; the new report supersedes its pending review and
candidate-state claims. The review blocker is now cleared, without inventing
human signoff or completing unsupported scope.

No code/remediation work remains for this bounded review request. Publication,
merge or broader features require a separate owner instruction. No release,
package, tag or announcement has been published.
