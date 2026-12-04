# Bounded retirement core review

Reviewed source commit: `153258cc4b9e4dd8d4cd156589aadfcf32e2675c`.

No additional confirmed source defect was found in the three files below. This was a read-only static review, limited to capture provenance, native proc/cgroup mapping, absence/reuse handling, two-snapshot race semantics, and bounded canonical parsing. No tests, daemon, network, privileged commands, or fixture execution were performed for this review. Referenced helper contracts outside these files were assumptions, not separately re-certified here.

## Historical defect and fix

The earlier actual `4d22ca9` capture failed because the lifecycle stored a bare image digest while the strict V2 binding requires `sha256:` followed by the digest. Current `captureRetirement` constructs the canonical image once and supplies it to both independent binding brackets. The strict binding validator remains unchanged. This fixes the diagnosed caller mismatch; it does not turn the preserved failed native runs (history 082) into successful qualification. Actual 153258c native execution is separate and was pending at review time.

## Core observations

- Capture requires the original strict live kernel session, matching API/container/name/label/transaction ownership, and current session checks. Native capture correlates the named cgroup leaf and its mount ID to the original held live cgroup descriptor, then repeats lifetime and named-tree checks. It binds the locator to the independently supplied service/boot/profile/graph/image/transaction binding on both sides of capture.
- The observer validates the current binding before and after observation. Only a missing final cgroup leaf qualifies as absence; missing/replaced ancestors, a replaced present leaf, wrong identities/mount IDs/types, unsupported native mapping, and read errors refuse. A present domain requires recursive `populated=0` plus empty direct membership before an empty observation.
- Proc absence requires native procfs, supported statx mount identity, the full `/proc` root/device mapping without hidepid concealment, an own-native-PID check, and matching named/held proc roots around the known-PID lookup. ENOENT is accepted only after those checks. An extant reused PID is checked through bounded stat metadata (birth/state), without reading its environment, memory, namespaces, or file contents.
- Locator parsing rejects unknown fields and noncanonical bytes, enforces a 16 KiB input bound, canonical positive birth values, a bounded exact cgroup ancestry, approved distinct native identities, and exact full-CID cgroup binding. Non-Linux implementations refuse instead of simulating support.
- Two complete equal samples are required. Directory/root metadata and named ancestry are revalidated within each sample. This supports a conservative observation of two snapshots, not a continuous quiescence or action barrier. Unobservable ABA between observations and privileged host interference are not excluded by this mechanism.

## Limits and remaining contracts

This internal observer grants no journal authority, provider mutation, recovery, cleanup authorization, PID signalling, or Work admission. A structurally valid serialized locator is not cryptographic proof of capture origin; any future authority-bearing caller must durably bind the original validated capture and retain the independent service/boot/provenance requirements. API absence, these snapshots, or local descriptor closure alone do not prove late-action exclusion or global memory erasure. Provider/action-barrier integration and actual native qualification remain separate work.

## Exact reviewed sources

| File | SHA-256 |
| --- | --- |
| `internal/guard/retirement.go` | `73d2e3456e070e3f79a723e1ab760f36ff16332dffcc58a935eaae8a2f20f465` |
| `internal/guard/retirement_linux.go` | `6286a5c215c18d38097b94d06600787a9c00767cc7bee7cee4fe57cd01d29fea` |
| `internal/guard/retirement_other.go` | `782c6d40528084e3479aa38ae50412ab7d72addf5f23f8cf9874c0ba75761d4b` |
