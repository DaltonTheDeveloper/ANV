# 179: fix demonstrated remote checks and add offline Debian candidates

Pulled first, read the handoff/final report/release gate and updated the mandatory
contract before editing. Same branch/draft PR #2; no merge/publication/force push.
Full cross-platform release BLOCKED/all80 aggregate gates pending; goal active.

## Original actual failures

Both native Docker remote jobs at sourceb8d8783 complete the wrong-binding negative
and then fail the source-free remote-check. Both Podman remote-signed jobs at
sourcefafea85 fail the clean-source assertion before remote setup: their output
directory is an untracked path in the checkout. Normal native preludes are not
end-to-end remote acceptance. [Four original ZIPs, API digest/size/source links
and bounded inventory checks](179-original-failure-proof.json) preserve failures.
This is original evidence inspection, not independent native execution.

Code inspection reproduces a deterministic Docker incompatibility: the existing
guard always emits `runtime transaction: <32 lowercase hex>\n` to the journaled
call's stderr before guest execution. The remote capability's empty-stderr check
therefore rejects that successful journaled result. Generic original refusal
alone does not establish the exclusive historical failure stage/cause.

The remote adapter now separates only that exact first generated control line
after a successful Docker guard result. Every remaining guest stderr byte,
including prefix-like guest text and binary bytes, is retained. Missing/malformed
control metadata refuses. Capability still requires unchanged public bytes,
exact file count, status0 and empty guest stdout/stderr. Direct guard policy,
journal, native/kernel/resource checks, SSH diagnostic refusal and cleanup authority
are unchanged. Focused regressions require those distinctions. Podman changes
only the remote-signed shard's output/upload path to runner temp; previous cases,
budgets and the strict clean-checkout check remain.

## Independent packaging work while backend jobs ran

Added offline Debian DEVELOPMENT candidate construction for AMD64/ARM64, supplied
binary SHA/source/architecture, bounded held regular no-follow input, same pinned
staged/archive bytes, deterministic trusted dpkg-deb invocation, exact control/
data allowlist and exclusive output. No maintainer hooks/triggers/service/config/
vault/key payload is accepted. ELF header/source labels are not native attestation;
metadata explicitly claims neither release nor full-product qualification.

The new opt-in native CI fixture uses a fresh dedicated install root, dpkg database
and log outside checkout, with pinned package bytes, empty initial status, fixed
scrubbed sudo commands, install/query/native exact version/purge and synthetic
original/vault/unrelated byte/identity/mode/mtime retention. No host-root install,
network/download, owner data migration, service or account is introduced. Failed
state and pending-false checkpoint remain. Commands are synchronized separately;
the final report requires a successful actual producer job, not JSON readability.
This workspace has no root/sudo; package-manager installation was NOT run here.
Native Linux CI adds this separate component and always uploads its external
evidence. Six-platform/VM/online/final package gates remain unchanged.

## Checks and review

Five actual dpkg-deb archive controls pass, including inert synthetic ELF-header
payloads (never executed), repeatability across umasks, mismatched hashes/arch/
source, FIFO/symlink/oversize inputs, existing outputs, and actual repacked hooks/
set-ID/extra/changed payload refusals. Local actual AMD64 Go-binary packages build
identically twice, extract exact bytes and run the expected version. That binary
was compiled from runtime sourceb8d8783 before the remote fix; this is an archive/
extraction control, not fresh installed/root/ARM64/current release qualification.

Full local race/vet and focused remote regressions pass;12 completion and4 source
archive controls pass. No unrelated historical artifact replay was repeated.
[Early package review](179-early-review.md), [package implementation review](179-security-review.md)
and [separate remote-fix review](179-remote-review.md) find no concrete blocker
in their frozen scopes. Exact source hashes and command outputs are retained. Actual fresh
remote/backend/native package execution remains mandatory and pending.

## Next

Request fresh source-matched existing workflows, inspect the first actual failure
and preserve it. Complete common native/desktop VM/no-share/WSL2 admission/setup/
recovery, full PTY/cancellation, enforced online network policy and separate limited
real Codex/Claude/generic agent auth, portable trusted application injection/faults,
full attack matrix, six final packages/reproducibility and independent final review.
Runner/account choices remain owner-deferred. No Linux-subset completion or full
product ETA. Historical usage-policy notices still have no available diagnosis.
