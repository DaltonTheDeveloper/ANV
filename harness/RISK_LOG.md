# Risk log
- HIGH: Owner-only approval provenance is not yet designed/verified. Never enable secret-bearing trusted run based only on same-UID files or a prompt.
- HIGH: Trusted run remains incomplete; staging supports selected existing text paths only; first Linux offline guard matrix passes. Full matrix and independent review pending.
- Toolchain: /usr/bin/go is an unrelated program, not the Go compiler; verified official Go 1.27.4 installed under /workspace/scratch/toolchain/go; use an explicit GO path in this executor.
