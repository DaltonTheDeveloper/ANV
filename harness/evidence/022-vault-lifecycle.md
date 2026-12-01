# Vault lifecycle phase — 2026-12-01

Implemented encrypted private backup, rotation/recovery into fresh private
generations with fresh signing authorities, and inert reference-file repair.
Keys use bounded stdin only. No source/ciphertext/authority is deleted or changed.
Existing outputs and same-key/no-op rotation refuse. Correct old/backup key is
required; no lost-key recovery or provider-side revocation is invented.

Local Linux amd64 Go 1.27.4 vault/CLI race tests pass. They verify byte-identical
original/backup ciphertext, exact multiline value retention, new-key unlocking
and old-key refusal, distinct new authorities, old-signature rejection in both
rotated and restored generations, retained original authority, overwrite refusal
and validation-before-create on wrong/no-op keys. New six-native CLI smoke steps
exercise backup/rotate/recover/refs; their actual native result is pending CI.

Earlier six-native proof 021 applies through 2452d03, before lifecycle code, and
must not be silently presented as native evidence for new code. Full-product
contract remains incomplete/BLOCKED; no merge/publication is authorized.
