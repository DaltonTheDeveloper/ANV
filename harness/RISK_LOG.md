# Risk log
- HIGH: Owner approval now uses signed plans and a key outside the guarded agent; independent security review pending. Host agents with owner shell access remain outside scope.
- HIGH: First synthetic trusted run passes; staging supports selected existing text paths only; first Linux offline guard matrix passes. Full matrix and independent review pending.
- Toolchain: /usr/bin/go is an unrelated program, not the Go compiler; verified official Go 1.27.4 installed under /workspace/scratch/toolchain/go; use an explicit GO path in this executor.

- Resolved delivery blocker: owner updated connector access; permission was rechecked, branch pushed and draft PR #1 opened.

- Cleanup hardening: known labelled transactions replace ID-only cleanup. Daemon loss or host crash may still require manual orphan inspection. No crash-consistency fault-injection proof yet.

- Compiler selection corrected: CI now pins the verified Go 1.27.4 candidate compiler rather than selecting from the minimum module language version. Local govulncheck v1.10.0 found no known vulnerabilities in its reported database snapshot; this is not independent review.

- Medium signed-expiry lifecycle finding fixed: execution is now bounded by the signed expiry. Real regression fails against the previous code and passes after remediation. Pre-fix artifacts are historical; replacement artifacts passed repeated local and cross-host byte comparison, checksum verification and binary vulnerability scanning. Independent review remains pending.
