# Risk log
- HIGH: Owner approval now uses signed plans and a key outside the guarded agent; independent security review pending. Host agents with owner shell access remain outside scope.
- HIGH: First synthetic trusted run passes; staging supports selected existing text paths only; first Linux offline guard matrix passes. Full matrix and independent review pending.
- Toolchain: /usr/bin/go is an unrelated program, not the Go compiler; verified official Go 1.27.4 installed under /workspace/scratch/toolchain/go; use an explicit GO path in this executor.

- Resolved delivery blocker: owner updated connector access; permission was rechecked, branch pushed and draft PR #1 opened.

- Cleanup hardening: known labelled transactions replace ID-only cleanup. Daemon loss or host crash may still require manual orphan inspection. No crash-consistency fault-injection proof yet.
