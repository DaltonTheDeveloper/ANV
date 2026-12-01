# Common dotenv phase — 2026-12-01

Implemented documented non-evaluating common dotenv grammar (design/DOTENV.md)
and authenticated V2 canonical JSON storage. Existing V1 vaults retain their
strict literal interpretation, including trailing spaces. Public .anv validation
uses its original independent canonical parser; inert format is unchanged.

Local Go 1.27.4 race tests pass for parser, V1/V2 vault, approvals, staging,
guard and CLI. Tests cover CRLF/export/quotes/comments/multiline, literal shell
punctuation without evaluation, malformed/ambiguous input, case-fold collisions,
V2 byte tampering/canonical JSON, encoded-size refusal before create, and exact
legacy Names/approved Use value retention. Host input originals remain intact.

Added real Linux trusted-run multiline env-injection regression with a harmless
program that would succeed if line transport accidentally accepted the value.
The same image/argv and single-line selected value must succeed first. The
authorized multiline document must fail without any remaining container. This
new real-container result is pending CI until actually observed; no mock counts.

Docker CR/LF refusal is preserved. Multiline storage is not a portable injection
claim; migration, rotation/recovery, common backends, online profiles, PTY/general
patches, native packages and final review remain incomplete mandatory gates.
Release readiness stays BLOCKED for the full product, not redefined to this phase.
