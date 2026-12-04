# Phase156 early backend design review

Read-only design review at HEAD `d79c25fc821d0ae4f3ca4cc6c04513a8106e20fc`; no implementation edits, tests, provider/native operations or new delegation. The proposed fixture can use the existing finite CLI ordering without new guest input, release tokens or API controls, subject to the pacing and join requirements below. This is not native acceptance or public/full-product qualification.

`cmd/anv/work_changes.go:38–58` invokes finite Work, then synchronous output publication. `publishPodmanFiniteOutput` at line64 writes the entire captured stdout before stderr and returns only after both writes. Normal cleanup has already completed (`internal/guard/podman_owner.go:31–48`). Only afterward does `runWorkChangesUsing` recheck context, pinned signer bytes, snapshot and the original-digest plan, build the patch, call exclusive `writeNew`, and print its footer (`cmd/anv/work_changes.go:149–201`). Therefore blocking that actual owner stdout write can keep final authority revalidation pending without changing production code.

The material correction is mathematical: “stdout exceeds 4096 bytes” alone does not suffice after a prefix read. Let C be the verified pipe capacity, P the total bytes consumed before mutation, and N the known guest stdout size. Require N>C+P. For example, a fixed 16KiB public payload and an exact prefix of at most 128 bytes provide margin for a verified 4096-byte pipe; N=4097/P=128 does not. Set and read back capacity before starting any Work. Refuse an unsupported capacity rather than assume page size. Child stdout must be the pipe's direct `*os.File`, with no other reader/copier. Read exactly P bytes directly, without buffered read-ahead, and require the known prefix. Keep the sole read end open throughout; close the parent's duplicate write end after child.Start so only the actual child/its descendants hold stdout writers. Kernel buffering/chunked writes do not invalidate the bound when every consumed byte is counted. The child's original process should still be unreaped/live at mutation; early exit or incomplete prefix refuses.

Mutate only the dedicated synthetic plan or pinned public-key file. Validate the original regular/private/single-link file and identity; write a nonidentical bounded alternative, check full write/sync/close, and reread/hash the exact result. Keep the changed authority in place until the owner has exited. A same-length 32-byte signer change tests the exact pinned-byte check; a valid changed plan with the original CLI digest tests plan revalidation. Record before/after identities and hashes, which specific authority changed, and unchanged source bytes/metadata. Do not use stdout text to authorize mutation or cleanup: it paces a closed fixture only.

Drain owned stderr concurrently from the start so its earlier diagnostics cannot block progress; neither output should use Cmd's implicit copier. After mutation, drain stdout and stderr to genuine bounded EOF and join the exact child. Use the remaining unchanged fixture deadline and a bounded shared drain/join allowance; cap+1 reads, early EOF, write/close errors, cancellation or any forced process/FD closure must fail acceptance. Failure cleanup closes only owned pipes and joins local goroutines/processes, and confers no provider cleanup authority. A blocked writer cannot be made context-aware merely by checking context before Write. Do not introduce WaitDelay as an EOF oracle.

Each negative must show actual owner exit 1 with the expected closed staging/authority refusal, exact complete public guest stdout/stderr, no owner completion/status/export footer, and raw-Lstat absence of the patch. Guest stdout is permitted and must not be relabeled as a successful result. Require the existing full native-bound done journal, exact before/after resources, original source identity/mode/mtime/bytes, and unchanged runtime receipt rules. Those post-run proofs establish normal cleanup independently of the pipe barrier; do not use the pending-exec retained-cancellation oracle here. Preserve bounded raw output/hash, pipe capacity, prefix length/hash, mutation receipts and the actual status/diagnostic for offline review.

Integrate closed finite authority modes into the Go fixture and discovery with distinct expected case counts/classification. The existing finite normal helper requires a patch and normal footer, so do not reuse those success assertions verbatim. Keep its actual state-path/full-loader binding. Run one legacy plan-change and two signed plan/signer-change transactions per architecture; no extra normal Work transaction is needed in each case. Existing normal CLI cases supply the positive counterpart and stay mandatory. Stop after any failed subcase and retain its exact profile. Existing 900s Go/1000s process/provider limits and current normal/recovery coverage should remain unchanged; actual timing and both-architecture proof remain pending.

Relevant SHA256 values:

```json
{
  "AGENTS.md": "779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795",
  "cmd/anv/work_changes.go": "78384dacfe7f9076d7911deca9c7858eb8aa26f1b963f3995afc7d4bf9d69e6f",
  "cmd/anv/main.go": "f13a1ea0cc851a12bba79f1da8b7b01a297f7cced3fa429f0d4c48f0b692c156",
  "internal/guard/podman_owner.go": "a1f19b6f0f4992671e67add9ca4e603a4ad250995f636dd268f055b10a369de1",
  "internal/guard/podman_owner_linux.go": "d52a5e02476444da4b5afb19266ae337f0885ed2bd9a564d97ff3de840405271",
  "internal/guard/podman_work_linux.go": "fc21e2c7e181320dc72aa94ab2652359496d2f58569a8e7a52aeb41ec2f156fc",
  "internal/guard/podman_work_acceptance_linux_test.go": "de118c2f201318b9082aaa41d6963312c572cd811fa9443de41cb5276034e35d",
  "internal/guard/podman_finite_owner_acceptance_linux_test.go": "7e17c2ecf8d655bf802e4c816bd57ba9ec2067df25b21b06fee5804b5f27dd0e",
  "harness/probe/changes_linux.go": "e7666e66fc5938274ba3147ebf6e31091b1d35b22f3e2267c6026cca9badfd3e",
  "harness/podman_discovery.py": "c33a131c708b09d83fd450188133dc25c68d69e1a63b1dea296f64e456dd0c67"
}
```
