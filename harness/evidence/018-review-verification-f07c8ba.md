# Verification addendum: f07c8ba gate remediations and V2 dotenv design

Date: 2026-12-01 UTC.
Reviewer: separate delegated automated security-review agent.
Original report and earlier verification addendum remain unchanged.
No production files or repository evidence were edited by this reviewer.

## Scope and disposition

Primary verified revision:
f07c8bada6d75aa900b3cbf3fb5cb2e34c86128a.

Follow-up native-driver controls separately verified at:
4c1c4543243232c60bd562f63d4a8bd247945a44.

The new common-dotenv/versioned-vault design was reviewed before implementation
and its working-tree implementation was inspected as it became commit 1b61567.
This addendum is not final-code review of the product and does not certify native
Windows/macOS/arm64/WSL2 or online-provider operation. No synthetic metadata
fixture was recorded as actual native evidence.

F1 and the identified validator source/freshness/schema aspects of F2 are
remediated at f07c8ba under the controls below. The minor kernel field type
omission found at f07 is corrected by 4c1c454. A metadata checker validates
consistency and required provenance fields; it cannot itself manufacture or
authenticate actual native execution from declarations. Real runner logs,
candidate identity and final independent evidence review remain mandatory.

All full product gates remain incomplete/BLOCKED; passing native-core work alone
does not complete native lifecycle, backend/VM, online-agent, packaging or review
requirements.

## Independent f07c8ba tests

Tests used a clean temporary shared clone checked out at the exact revision.
The parent worktree and completion records were not changed.
PYTHONDONTWRITEBYTECODE=1 avoided generated caches in the real repository.
All fixture logs explicitly said they were synthetic validator controls, not
native/provider evidence.

Committed checker tests: six tests passed, exit 0.

Independent fixture results:

| Control | Actual outcome |
| --- | --- |
| structurally valid full metadata fixture | accepted (validator positive control only) |
| native gate relabelled documentation/all | refused |
| mandatory attack list removed | refused |
| nonexistent source commit | refused by Git object lookup |
| existing stale application source/tree | refused |
| missing runner observations | refused |
| wrong observed OS | refused |
| wrong observed architecture | refused |
| absent/empty kernel | refused |
| translated execution true | refused |
| execution method qemu | refused |
| missing candidate digest | refused |
| malformed candidate digest | refused |
| WSL2 host architecture mismatch | refused |
| relevant tracked unstaged source changed | refused |
| relevant staged source changed | refused |
| relevant untracked source added | refused |
| documentation-only README change | accepted (unchanged application proof control) |

The source tree includes application/security/build/harness paths and is compared
against an existing commit and current HEAD. Relevant working-tree changes now
invalidate pass evidence as intended. Expand SOURCE_PATHS whenever new security,
backend, agent, network, native, installer or packaging paths are introduced.

Optimized interpreter controls were actual subprocesses, not mocked booleans:

- python3 -O harness/completion.py --require-complete: exit 2, optimization refused.
- python3 -OO harness/completion.py --require-complete: exit 2, optimization refused.
- PYTHONOPTIMIZE=1 python3 harness/completion.py --require-complete: exit 2,
  optimization refused.

The former assertion-removal bypass is therefore closed in this checker.
At f07, kernel=True still satisfied the truthiness check. This is a minor schema
omission rather than native attestation; 4c1c454 now explicitly requires a
nonempty string. Other provenance declarations still need actual legitimate
runner records, not just syntactically correct values.

## Native-driver control identified and follow-up checked

### f07c8ba observation

harness/native_core.py initially used assert-based checks without rejecting
optimized Python and checked GOHOSTOS/GOHOSTARCH but not effective target
GOOS/GOARCH or the built candidate's actual machine type.

Actual local control:

    python3 -O harness/native_core.py linux/arm64 TEMP_OUTPUT

on this Linux amd64 host exited 0 and printed:

    Native linux/arm64 CLI/core smoke PASS; full completion gates remain pending

Its JSON correctly observed architecture=amd64 and its actual candidate was
ELF class 2, machine 62 (x86-64). This was an amd64 test, NOT native arm64
evidence. The full f07 completion checker would reject that mismatched record;
the issue was the standalone driver's false target PASS and disabled checks.

A separate normal-interpreter GOARCH=386 override attempt failed on this host
with exec-format errors in the actual test binaries; no successful wrong-target
execution is claimed for that attempt. On arm64 macOS/Windows, inherited x64
target selection can potentially execute under translation while the Python
driver remains native, so target and binary identity must be checked explicitly.

### 4c1c454 follow-up

The new driver rejects optimized mode before its assertions can disappear,
overrides GOOS/GOARCH and selected Go configuration controls, checks both host
and target Go environment, and checks actual PE/ELF/Mach-O machine identity.

Actual independent controls on this Linux amd64 host:

- -O and -OO wrong-target invocations: nonzero, explicit optimization refusal.
- Normal linux/arm64 request on amd64: nonzero before output directory creation.
- Intentionally inherited GOOS=windows and GOARCH=386, requesting linux/amd64:
  actual native-core run passed with observed Go host/target
  [linux, amd64, linux, amd64] and ELF machine 62.

This verifies Linux amd64 driver controls and its native-core smoke only. It does
not test another native OS/architecture, Docker/Podman VM or online agent.
Native Windows/macOS driver branches and ACL implementations require their actual
runner results and later exact-source review.

The descriptor-based Darwin ACL implementation in 4c1c454 is a stronger design
than the earlier /dev/fd path listing. Its C API declarations should explicitly
include the header declaring filesec APIs, and actual native compile/runtime
results determine support. Apple's primary declaration reference is:
https://github.com/apple/darwin-xnu/blob/main/bsd/sys/fcntl.h .
Apple's copyfile implementation separately releases returned ACL and filesec
objects; no use-after-free finding was established from that pattern:
https://github.com/apple-oss-distributions/copyfile/blob/main/copyfile.c .

## Common dotenv and V2 encrypted document design review

The proposed separation is appropriate:

1. Preserve ParseLegacy for V1 encrypted raw dotenv bytes, including literal
   trailing spaces and its exact original grammar. Do not silently reparse old
   secrets under the new whitespace/quoting semantics.
2. New imports parse documented common non-evaluating syntax and store canonical
   string-to-string JSON under the distinct authenticated ANV-VAULT-2 header.
3. Authenticate the exact selected version header as AEAD associated data.
   Unknown headers, authentication failure or malformed V2 JSON must refuse;
   never fall back to a different parser on failure.
4. Canonical re-encoding equality rejects duplicate JSON keys, alternate key
   spellings/encodings, null coercions and alternate whitespace. Validate names,
   value types/UTF-8/NUL, case-fold collisions, counts and byte limits.
5. Preserve inert .anv output separately from import permissiveness. Canonical
   public reference validation must remain exact; a dedicated legacy/canonical
   parser avoids accidentally changing legacy public-name acceptance.
6. Literal dollar signs, command-looking text and backticks remain data. Parsing
   must not read the host environment, invoke a shell or evaluate interpolation.
   Define whitespace, CRLF, export, inline comments, quotes, escapes and multiline
   behavior publicly; include unquoted/single-quoted Windows path controls.
7. Bound encoded JSON size before writing. Default JSON encoding expands certain
   characters and escapes; input <=1 MiB does not imply encoded payload <=1 MiB.
   The inspected implementation checks canonical length before privateWrite,
   avoiding import-success followed by an oversized unreadable vault.
8. Keep the Docker trusted env-file CR/LF refusal. Multiline secret storage is
   not multiline environment transport support. No secret-bearing source mount,
   shell quoting workaround or credential proxy is authorized by this change.

Suggested required regressions:
- V1 fixture with literal trailing spaces survives actual Names/Use and future
  rotation byte-for-byte.
- V2 CRLF/export/quotes/comments/multiline/literal-dollar import resolves exact
  expected strings without reading any host variable.
- Every ciphertext/header byte tamper refuses; V1/V2 header substitution fails.
- Authenticated malformed/duplicate/case-fold-colliding/noncanonical V2 documents
  refuse without value output.
- Encoded-size boundary refuses before creating a new vault; normal large values
  still round-trip through the same bounded reader.
- Public .anv remains inert/canonical at create/load/export.
- Trusted-run still refuses CR/LF rather than manufacturing extra env entries.

The inspected working-tree implementation addresses the main design points:
V1 ParseLegacy dispatch, distinct authenticated V2 header, canonical JSON and
portable key validation, and encoded-size refusal before writing. This is a
bounded source/design assessment, not a native/integration signoff.

## Historical baseline harness compatibility after V2

The historical orphan regression prepares a fixture then executes f454219.
If it uses current CLI import after V2 becomes default, that old executable
cannot read the V2 vault and fails before the running-container positive control.
This would invalidate the historical lifecycle reproducer without indicating a
new runtime security fix.

For expect_orphan baseline controls, prepare/import/owner-init/plan/approve using
the baseline executable itself and its synthetic legacy format. Current fixed
cases should continue using the current V2 CLI. Do not add a product legacy
writer or weaken the running baseline/orphan assertion. Re-run the real existing
Linux container matrix after this harness adaptation. This observation was sent
to the parent before the V2 CI result; no adaptation is claimed verified here.

## Final disposition

The completion validator remediations tested at f07 and driver follow-up at
4c1c454 resolve the reproduced integrity controls within their exact scope.
No final native, online-agent, full-product, merge or publication approval is
given. Existing review reports remain historical, and all actual full product
gates still require real evidence.
