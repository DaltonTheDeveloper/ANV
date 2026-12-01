# Risk log
- HIGH: Owner approval now uses signed plans and a key outside the guarded agent; independent security review pending. Host agents with owner shell access remain outside scope.
- HIGH: First synthetic trusted run passes; staging supports selected existing text paths only; first Linux offline guard matrix passes. Full matrix and independent review pending.
- Toolchain: /usr/bin/go is an unrelated program, not the Go compiler; verified official Go 1.27.4 installed under /workspace/scratch/toolchain/go; use an explicit GO path in this executor.

- External delivery blocker: GitHub push rejected HTTP 403. Verified connector installation URL was given to owner; do not retry until owner requests and permissions are rechecked.
