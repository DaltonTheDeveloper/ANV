# Bounded nft compiler correction review

Baseline `2a2298ed5cce07eda7a183175edfb5f9161a2384`; frozen five paths in the adjacent manifest. No shared edits, root/nft/namespace execution or provider/daemon operations. Snapshot `/workspace/scratch/anv-security-online-vj6l6zwd/nft-compiler-fix`.

**Verdict:** no scoped blocker. Four redundant meta-l4proto TCP dependencies are removed from generated allow rules; exact typed IPv4 address, TCP port, return established-state and verdict expressions remain. This matches nft1.0.9's captured typed-payload representation. No unknown expression, alternate protocol or broad fallback is accepted. The comparator/canonicalizer/table-absence suffix is byte-identical to baseline. Typed IP/TCP payloads retain their nft protocol/family semantics; actual packet-level verification is still required.

The supplied 2676-byte ZIP independently hashes to `1ad71927b56e379149cb0516a415be9480d43ff10628b05141922accdac95a25`. The pinned JSON fixture exactly matches its fixed-public nft log line after removing only Go log indentation and restoring the line ending (fixture SHA256 `71157885373d93a832d5a8d05060822cb5101720ac48f9c98578880e25114b50`). Earlier cross-chain ordering concern is withdrawn: the existing canonicalizer already groups declarations by chain while preserving within-chain rule order. No generator ordering change is needed.

The isolated native roundtrip adds host-blocked and host-active shapes using the same fixed unused interface name inside its independently checked child namespace; native-parent mapping, bounds, shared child deadline and no-host-fallback remain. It does not mutate actual host rules. Diagnostic count expectations change by exactly the removed expressions.

One focused isolated race command executed with the cached Go toolchain and network dependency fetching disabled: `go test -race ./internal/guard -run '^(TestOnlineFirewallCapturedKernelTCPShape|TestOnlineFailureHintsAreClosedAndDoNotAdmitSchema)$' -count=1`. PASS1.100s. Captured positive plus 15 nonvacuous protocol/address/port/state/verdict/extra-expression/duplicate mutants and diagnostic strict-refusal controls pass. Log `focused-controls.log`. No actual native roundtrip was executed by this reviewer.

The earlier native failure remains failed. Full native firewall/workflow and authenticated Codex qualification remain pending CI/account execution; no broader platform, completion or release grant. Mac name-only diagnostics are separately reviewed in `/workspace/scratch/anv187-mac-names-security-review.md`.
