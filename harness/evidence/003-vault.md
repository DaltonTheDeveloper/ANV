# Core vault — 2026-12-01

`make verify GO=/workspace/scratch/toolchain/go/bin/go`: passed race-enabled
unit/integration tests, vet and trimpath build. Tests use synthetic literals only.
Coverage includes literal import, names-only output, original source retention,
inert public output, ciphertext plaintext absence, wrong key, modification of
every encrypted byte, duplicate import, vault symlink and incomplete commands.
AES-256-GCM uses an owner-supplied 32-byte random key and random nonce.
No key persistence, password mode, secret printing or trusted-run implemented.

Remaining: independent review, more filesystem adversarial cases, vault recovery
UX, staging, real Docker acceptance, owner-only trusted-run authorization.
