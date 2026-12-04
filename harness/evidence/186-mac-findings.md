# Current macOS supplementary-group fixture correction

Both source149 native macOS jobs fail before privilege drop at the account
directory-membership assertion, not at clone or package execution. Original
current-run artifacts1533B ARM64/1531B AMD64 pass API digest/size, two bounded
regular members/EOF and20 successful command checks. Last command creates the
disabled-login AuthenticationAuthority. Checkout reported in both originals is
f65e8832b80124accfabfbc75608324ba3bbe92a. Pins and local original paths are in
anv186-mac-original-pins.json; no historical artifact was replayed.

The old assertion was set(os.getgrouplist(user,staff))=={staff}. It did not record
returned GIDs, so their specific identities remain UNKNOWN. Both actual traces
identify this predicate. Cache/user/package success beyond that predicate is not
claimed; root sudoers query, process drop and new-user policy tests were not reached.

Source-backed distinction: Darwin's extended getgroups libc entry point queries
directory membership with getgrouplist. CPython3.12.10 calls getgroups selected by
Darwin headers. That extended list is not an oracle for the setgroups kernel list.
References: python/cpython v3.12.10 Modules/posixmodule.c; Apple Libc
71bbe350ab79eef58113991d817ccc6165061a64 sys/getgroups.c and include/unistd.h.

Implemented only in the three assigned Homebrew files:

- Directory memberships are a distinct bounded policy: primary staff20, and only
  native everyone12/localaccounts61 may additionally qualify. Both name-to-GID
  and GID-to-name mappings are checked. Unknown, privileged, duplicate, malformed
  or missing-primary memberships refuse. These groups confer ordinary authority;
  this is a newly explicit native policy assumption pending real receipts, not
  a claim that those specific groups caused the old failure.
- Actual observed directory memberships now reach setup-pending.json BEFORE
  qualification/refusal, preventing another blind equality failure.
- setgroups([staff]), setgid and setuid stay. The exact public legacy system-libc
  getgroups symbol is called with an explicit bounded unsigned32 gid_t ABI;
  count/error/ABI changes or missing symbols refuse without DARWIN_EXTSN fallback.
  Kernel supplementary groups must equal staff-only after drop, at context load
  and before every wrapped command. Real/effective UID/GID and privileged-group
  checks remain.
- The Ruby subprocess independently calls the same public legacy symbol through
  explicit Fiddle signatures and requires staff-only kernel groups. Its separate
  Process.groups directory list must remain within the root-qualified list.
- Root no-sudo query, actual outside-policy harmless sudo refusal, custom-prefix/
  nested-sandbox tests, exact outer PROFILE, all network/IPC controls, source/
  cache custody and original installation ownership remain unchanged.

Twelve local package/group test groups PASS0.029s; three new groups cover exact
directory policy/refusals, choosing the kernel oracle instead of Python's extended
list, and bounded legacy ABI failures/duplicates/missing-symbol refusal. Python
compilation and scoped diff check pass. This is synthetic Linux testing of policy
and ABI-call handling, not actual macOS FFI/Ruby execution or a package pass.

Fresh actual macOS AMD64/ARM64 CI must establish observed memberships, exact
legacy ABI behavior in both processes, no-sudo/drop, unchanged policy controls
and install/test/remove. Existing hosted macos-15 and macos-15-intel runners plus
their already-required cached native Homebrew/Ruby and fixture sudo are sufficient
prerequisites to attempt it; no new external hardware or real agent test account
is required for this fixture fix. No commit/push/status document changes by this
subagent. Independent scoped security review is complete with no concrete remaining finding;
report anv186-mac-security-review.md SHA256
30c22a2d546088953445b588d325f726fd4a31fd06a41818945065440c260dd9,
manifest anv186-mac-security-review.hashes.json SHA256
82cc0b0cb44c849c76d3a12a285b45dcc63db16ce941b22606545a524f76bc5e.
Reviewer ran three isolated synthetic group-test groups PASS0.006s. Native
qualification remains pending.
