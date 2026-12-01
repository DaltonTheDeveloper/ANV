# Common dotenv and versioned storage

New imports support LF/CRLF, a leading UTF-8 BOM, optional export, spaces around
the equals sign, blank/comment lines, quoted values and quoted multiline values.
Unquoted values trim trailing spaces; an inline comment starts at # preceded by
whitespace (or at the start of a value). Embedded URL fragments remain literal.
Single quotes are literal; double quotes decode newline, carriage return, tab,
backslash, escaped quote and escaped dollar. Unsupported escapes, unmatched
quotes, text after a closing quote, invalid UTF-8/NUL, bare CR, duplicate names
and case-fold collisions are refused. Names remain ASCII environment identifiers.

Nothing expands variables, executes shell commands, sources files or reads host
environment. Dollar signs/backticks are data, including password punctuation.
This is a documented common grammar, not a claim to emulate every dotenv library.
The total input/encoded document limit is 1 MiB; each value is at most 64 KiB and
there are at most 4096 names. JSON expansion is checked before creating a vault.

New vaults use authenticated header ANV-VAULT-2 followed by nonce and AES-GCM
ciphertext of canonical JSON names/values. Header bytes are authenticated. Old
ANV-VAULT-1 data remains supported with its original strict literal parser, so
trailing whitespace in an existing stored credential is never silently trimmed
by an upgrade. V2 decryption never falls back to dotenv on error. Canonical JSON,
name/type/case/size validation prevent ambiguous serialized documents. The raw
source remains untouched; safe migration outside agent access is separate work.

Public .anv is unchanged: exact sorted NAME=anv://NAME LF records only, validated
independently of common import syntax. No secret-printing or proxy command exists.

Multiline storage does not imply multiline runtime transport. The existing
Docker trusted-run still refuses CR/LF values before its line-oriented env-file
transport. Actual positive/negative container controls check that an authorized
multiline value cannot add another environment record. Portable lossless trusted
application injection remains a mandatory unfinished product requirement.
