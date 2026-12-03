# 164: saved work plans and portable checksum production

2026-12-03. Same branch `feat/anv-v0.1-verification`, draft PR #2. Pulled before
edits, read required handoff/report/gate/AGENTS and updated the full cross-platform
contract first. Goal ACTIVE; full release BLOCKED/all80 aggregate gates pending.
No merge, tag, release, publication, force push or runner/account decision.

## Implemented workflow

`work-plan` saves bounded canonical public JSON for the four existing finite/PTY
reviewed-change commands. `work-run` verifies the separately supplied SHA256 and
re-enters the existing dispatcher exactly once with the exact argv, context and
original input/output handles. This preserves the original terminal identities
and current snapshot/signer/change-plan, patch exclusivity, platform/profile,
guard and cleanup checks. Internal guard sources and ordinary dispatch remain
unchanged. [Usage](../../docs/WORK_PLANS.md).

Saving validates syntax only and does not dereference stored owner inputs, read
stdin, access a vault or call a runtime. Owner paths use native absolute syntax;
guest programs keep POSIX absolute syntax on all hosts. Invalid UTF-8, unknown/
duplicate leading flags, nested plans, recovery/key/network options, foreign
schema, duplicate/alternative JSON and wrong digests refuse. Only two existing
runtime selectors and four exact work commands are admitted. Arguments after
the guest program remain literal data. The file is public reusable intent, not
cached authority, a secret approval or a single-use/retry token. Existing output
still refuses. Caller-owned files/parents and separately retained digest remain
trusted owner inputs; never put project/auth values in task arguments.

All six native CLI drivers now require exact PASS markers for five new Go test
groups and exercise the four real compiled CLI plan forms. Legacy V1 and signed
V2 snapshots each have their own matching change plan. Both primary assembler
and supplementary reader require exactTrue native work-plan proof and preserve
that field in target provenance. Existing eight native dependency sessions now
save and run their exact command through this adapter. All71 jobs and existing
bounds remain. Actual new six-native/finite/PTY/Podman execution qualification is
pending; no new backend/network/authentication scope is admitted.

## Review, findings and checks

Early and final bounded independent reviews cover the implementation; the final
checksum addendum covers ten sources. Fixed two integration gaps: the primary
assembler initially omitted the new required native flag; and native legacy
plan cases initially reused a signed V2 snapshot, refusing before the intended
unsupported-platform check. Both now have explicit controls. ExactTrue proof
is enforced for missing/false/integer1 cases; the full six-target synthetic
assembler positive records it. Static normalization proves ordinary dispatch
and internal guards unchanged. [Backend review](164-backend-review.md),
[checksum addendum](164-backend-checksum-addendum.md), [security review](164-security-review.md),
[original controls/hash index](164-review-artifacts.json).

Local full race suite passes (cmd1.759s; unchanged internal packages cached),
vet exits0, and all67 Python tests pass10.000s. Inspection suite10 methods,
including actual synthetic full assembly and checksum-stanza execution, passes.
Go plan controls test exact context/I/O, canonical digest/64KiB and argv bounds,
invalid encodings/privileged shapes, cancellation and current authority mutations.
Independent controls also cover repaired-hash malformed JSON, FIFO/link objects,
exact64KiB boundary and single reentry. These are offline/parser/dispatch tests,
not independent native or provider execution. New hosted source acceptance is
pending. Required-complete must remain exit1 while full evidence is missing.

## Windows checksum fix is still pending native proof

Source163's two Windows CLI/core suites and full uploads pass, but supplementary
checksum preparation still fails. The earlier newline-only fix was incomplete:
Python sorts Windows Path objects without case sensitivity; the reader expects
case-sensitive filename order. The producer now explicitly sorts by `p.name`
and writes UTF-8 LF bytes on every platform. Reader membership/hash/A-B byte
equality stays strict. An independent PureWindowsPath/PurePosixPath comparison
and execution of the actual producer stanza reproduce the old mismatch even
after CRLF normalization and verify the new table. This is source-backed
reproduction, not inspection of the oversized original Windows bundles or proof
that every native cause is fixed.

Native drivers now run those inspection tests on all six actual hosts. A small
three-file original A/B checksum/report receipt uploads after the unchanged full
native upload and before supplementary parsing. Its prefix stays outside the
primary native-core download glob. This makes a future failure inspectable
without removing any full package/source/assembly requirement or increasing a
timeout. Fresh Windows/all-six assembly acceptance remains PENDING.

## Source163 actual dependency acceptance

Both original native AMD64/ARM64 ZIPs pass official API byte/size/SHA, exact
checkout/source/full-tree, driver/public-fixture hashes, actual image/tool/native
metadata, unchanged strict source-free prelude and channel checks. All eight
signed/legacy install/cache-miss cases pass with Node22.23.5/npm10.9.9. Five
same-image public network-canary positives per architecture bracket the four
offline refusals. Original transcripts and exact edit/create/delete or empty
patches replay successfully on separate synthetic Git copies. Reported CLI bytes
equal the previously inspected native candidate bytes, and relevant Go source
is unchanged between those source revisions.

This is author bounded original-archive/protected-evidence/patch replay, not
independent native execution. Original retention/resource statements remain
source-bound trusted fixture observations. These cases used the old direct
command; they do not qualify the new164 work-plan adapter. No online, Podman,
VM/WSL2 or full-product gate follows. [Two original ZIPs and result index](164-163-dependency-results.json).

## Final source163 CI and retained failures

Source `49b67bbd183d97bfca1d67d4952b7d46738bdf02`, actual checkout
`db560a0ee52d12fe81aa5c87f14857a4e04d6010`, finishes71 jobs:
64success/6failure/1skipped. Actual checkout and source full Git trees match.
The final snapshot and original failure ZIPs are retained. Failures:

| Component | Actual observation | Limit |
| --- | --- | --- |
| Windows AMD64 and ARM64 | supplementary checksum membership/equality refusal | native CLI/core and full uploads pass; assembly skipped |
| Docker reviewed AMD64 | capability check: current daemon custody / running custody refusal | before reviewed cases |
| Docker reviewed ARM64 | socket-delete case: daemon lifetime/mapping custody refusal | earlier completed cases do not qualify whole job |
| Podman AMD signed rejected finite | source-free journaled-forward terminal/native postgate refusal,35.80s | before intended rejected-result cases |
| Full-product gate | mandatory incomplete contract | all80 aggregate gates remain pending |

The three component failure causes remain unknown. Fixture numeric text is not
independent guest-status proof. No absence/cleanup, whole-cohort pass, timeout
increase, retry-based repair or causal diagnosis is inferred. Windows decoded
logs are API-decoded UTF-8, not original raw log archives. Old failures stay
historical failures even when another run passes.

## Next product work

Inspect new native checksum receipts, all-six candidates/assembly and saved-plan
dependency execution. Continue full native/VM/WSL2 common Docker/Podman admission
and recovery, active/unknown cancellation, explicit online network policies and
separate limited real Codex/Claude/generic authentication, portable trusted-app
injection/migration faults, full attack matrix, six final packages/reproduction
and final independent review. Runner/account choices remain deferred. The full
product cannot be replaced with a Linux subset; no defensible completion ETA yet.
