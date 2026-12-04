# Bounded live-publication implementation review

Uncommitted implementation over `46cf61e2b6ac4a78dfba9d61b929959e232ec65f`, copied before testing to `/workspace/scratch/anv-live-publication-review-pn1xybcq`. Scope: new podman_live_publication.go/test plus live-path changes in podman_provider.go, with copied existing exec/journal/binding/session dependencies. Early design `/workspace/scratch/anv-local-publication-design-review-46cf61e.md` remains separate. No shared edits, delegation, daemon, network, privilege, commit or push. Tests use synthetic private files, inert metadata, fake held interfaces and net.Pipe only.

**No confirmed implementation defect was found in this bounded static/unit scope.** This does not qualify a successful real local publication, post-ACK native fault, actual request order, performance, crash/lost reply, barrier, recovery, cleanup or public Work. The new actual positive/fault fixture under construction is outside these exact reviewed files.

## Association, publication and failure checks

The seal retains exact original journal/API/session/data pointer references. Lifetime and Parent interfaces must hold nonnil same-type pointers to nonzero-sized objects; reflection checks refuse nil, slices/nonpointer values and zero-sized identities without unsafe interface equality. The seal owns copied Parent identity and deep-copied locator Nodes. It is assigned only after the original native-start ACK and successful full post-native check. fail() and close() erase it. Earlier synthetic/retrospective metadata cannot acquire this seal through loading or ordinary publication.

liveMatches checks immutable journaled/provider mode, fresh non-recovered/non-poisoned/non-blocked state, matching independent binding, acknowledged resource flags, no candidate/closing/done/absence state, exact derived transaction/name/volume/mountpoint, selected API/service, CID/session/workspace/init and the sealed locator/Parent against both journal state and held Parent identity. Reacquired equal-valued session/Parent/lifetime objects refuse; original pointer identity is required. Protected root/profile correspondence is then established by the fresh binding and held checks, not by plausible root-shaped metadata alone.

Pure synthetic association deliberately can return true without native validation; it is explicitly documented as association-only. Such an object still cannot publish: liveCurrent independently validates the exact complete journal/native prefix, recomputes makeV2Binding against the selected actual service/boot/profile and calls the original held session. It repeats context/lifetime and association after those checks. Synthetic API/profile shapes do not replace real native/provision/held validation. This distinction is essential; liveMatches itself must never be used as admission or authority.

The new helper has an exact8-event allowlist, calls liveCurrent on both sides of the unchanged canonical storage appender and uses the special full-ID exec receipt appender only for exec-create-ack. Unsupported event or nonempty extraneous execution data refuses and fail-closes; there is no full/legacy fallback. Existing append retains exclusive publication, full write/private/native checks, file sync/close, directory sync and whole-prefix replay before memory promotion. A current-prefix failure poisons the journal, and every helper failure clears the seal and closes local handles without provider cleanup. Stored ACK bytes surviving failed return remain inert claims.

## Full boundary preservation and post-ACK result checks

Independent source comparison to exact46cf baseline confirms current, native, create, apiState, full publish and frozenFile function text remains unchanged. execFinite function text changes only the publication method name at the four intended event call sites. The transition diff adds seal construction/assignment and changes the four pause/unpause event publications; the existing full native/action/post-ACK calls remain. Product structural tests additionally pin full current/native body hashes and ordered semantic-boundary calls.

- Allocation and start still use full publication/capture checks. No local path exists before successful native start receipt.
- A begin local publication is followed by the existing full requested/native check before actual provider bytes. Exec-create ACK is followed immediately by the start hook's full native check; start-begin is followed by another full native check before upgraded POST submission.
- Exact finite IO/frame/terminal-inspect semantics remain unchanged. After terminal ACK the outer wrapper checks the complete result and full original native custody before returning usable data. Any publication/refusal error short-circuits to a zero result and permanent failure. Refused exit125–255 does not return a usable terminal result or trigger cleanup.
- Pause/unpause retain full old-phase checks before/after begin, full requested-phase checks before ACK and after ACK before success, preserving the earlier095 post-publication correction.
- Frozen export remains behind unchanged full current/native checks before/after read; no failed/pending controller can export.

As identified in the early design, fewer API snapshots during local fsync can miss a transient API-only drift restored before a later full boundary. This implementation does not cache full predicates or extend deadlines, but it is not proof of identical intermediate sampling/refusals or continuous isolation. Actual semantic-boundary mutation/fault controls remain required.

## Commands and actual outcomes

Go1.27.4 Linux/amd64. Inherited ANV_* removed; GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=1. Isolated command:

```
go test -race -count=1 -v ./internal/guard -run '^Test(PodmanLivePublication|JournaledPodman|V2ProviderProtocolPublicationFailureAndNoCleanup)'
```

PASS, exit0,4.019s. This executes three new live-publication groups (original association substitutions, closed kinds/real-binding refusal, full-boundary preservation), existing trace memory connection, provider no-cleanup/publication faults/failed-return cases, immutable/closed/canceled/recovered controller refusal and strict preallocation. No actual provider test selector executes. The tests do not enter a successful liveCurrent/native publication on this non-root synthetic host.

Independent `python3 /workspace/scratch/anv-live-publication-review-pn1xybcq/independent-source-controls.py` — exit0. It compares six unchanged function bodies and confirms the only execFinite change is method substitution, using preserved exact46cf source. Full log/control source is retained below. This is static comparison, not runtime call-order proof.

## Remaining required evidence

Actual native Linux amd64/arm64 must demonstrate successful local publication and the exact24-record/11POST trace under unchanged budgets; real publication-seam context/binding/journal/held faults; requested-phase/static-policy changes during ACK storage suppressing further action/results; and no producer cleanup. The basic success trace still cannot supply the full crash/lost-reply/late-action/action-barrier/recovery matrix. Record exact corrected sources and preserve failed46cf/earlier runs. No claim that this change resolves the reported AMD64 deadline is made here.

## Exact reviewed sources

Shared scoped source hashes were rechecked unchanged after these controls. Concurrent new fixture/evidence files are not covered.

| File | SHA-256 |
| --- | --- |
| `internal/guard/podman_live_publication.go` | `50a2db9a628325e60ca6eff3432843ca892fbd33fae6c360dcf3bd9334e98d08` |
| `internal/guard/podman_provider.go` | `b6a38e4bd90b5b44193e79a3ed2637a66ad128b73681538ba8b0b68cdf32e7d8` |
| `internal/guard/podman_live_publication_test.go` | `fc7cbe2370c606dc208c27260765dc935203bb05831e3c398d9262131aca7f96` |
| `internal/guard/podman_exec.go` | `3d26111edb8a32135b52cf950236fb306f72c298be07db462ff88d3ec4146dd4` |
| `internal/guard/podman_journal_store.go` | `7283643565d2df99946708b32f9c681bacedb5a611355ce60ff002676d661d64` |
| `internal/guard/podman_journal_model.go` | `bd139f6ba2eb41811df370e340381f6885f4c4dda375b3dc2b48fedc484f96c4` |
| `internal/guard/podman_journal_binding.go` | `fa68951d55cd47264038aad4c5fb4b41bb85daaa04777c3f94d4cef1e0ec71fa` |
| `internal/guard/kernel_session.go` | `72f20efc3620cce80530d7f8ce4304c2e747c90489e580dfaa0f7018a40cf0a5` |

## Preserved isolated evidence

- `/workspace/scratch/anv-live-publication-review-pn1xybcq/review-manifest.json`: `465eeae786b02f171c4a90db5eff3543b97b0a45b010d458308bf9b04c2d5a2a`
- `/workspace/scratch/anv-live-publication-review-pn1xybcq/review-isolated-tests.log`: `4c0817db14980c946e5a23c7fc04d0f39bee6fc9f8ada6baed0c856e46f0dca9`
- `/workspace/scratch/anv-live-publication-review-pn1xybcq/baseline-provider-46cf61e.go.txt`: `c2e99a88a44beb27c28e98097f238f664ffc5d5f29440811f99f2a2d2443247c`
- `/workspace/scratch/anv-live-publication-review-pn1xybcq/independent-source-controls.py`: `901299e93175fad65db5578f0e25842d6f271c3f5df02e99462d1bc34e3c85d0`
- `/workspace/scratch/anv-live-publication-review-pn1xybcq/independent-source-controls.log`: `cfb9053ed5a9da15e252e07707dcd28a36c7cb0079b2f117a3738189fb6cf29d`
- `/workspace/scratch/anv-live-publication-review-pn1xybcq/independent-function-comparison.json`: `cfb9053ed5a9da15e252e07707dcd28a36c7cb0079b2f117a3738189fb6cf29d`
