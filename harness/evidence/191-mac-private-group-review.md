# Independent review: phase 191 macOS private primary group

Verdict: no scoped blocker found in the frozen three-file delta. This is source review of an acceptance fixture, not macOS native qualification or product completion.

## Scope and snapshot

Reviewed `harness/homebrew_fixture.py`, unchanged `harness/homebrew_package.py`, and `harness/test_homebrew_package.py` against the author manifest. Exact snapshots are retained at `/workspace/scratch/anv191-private-group-review-ojfqlvfh`. Baseline HEAD: `17cf848097e90b88a7369c19ea1bca7a86a5f308`.

The findings report distinguishes the current observed Homebrew refusal from the earlier supplementary-group failure: the previous actual Python/kernel checks and outside/inside controls advanced to Homebrew's own privileged `staff` refusal. This review did not replay those native observations or independently retrieve their artifacts.

## Security and correctness observations

- The fixture creates a fresh disabled-login account and distinct same-name private primary group. Name/UID and group-name/GID lookups must report absence; GID is bounded to 20000..49999. The local group listing must also show no matching name or signed/unsigned matching GID before mutation.
- The new group record is read back with exact generated UUID, GID and sole membership. The root-owned context binds that tuple; native forward/reverse group mapping and sole membership are checked before dropping privileges and again through context validation. UUID readback is a provisioning observation; this does not claim atomic DirectoryService identity custody.
- Membership policy admits only this exact private primary role plus the existing exact ordinary directory roles. Unknown roles, duplicate or malformed lists, incorrect native mappings, and privileged staff/admin/root/wheel/sudo refuse. The existing optional printing/sharing roles still confer their ordinary authority; this is not a zero-authority or general agent-isolation claim.
- The root-owned source/cache custody, irreversibly dropped UID/GID, exact legacy kernel supplementary list, independent Ruby kernel check and Homebrew's own nested-sandbox/default-prefix checks remain mandatory. The root sudoers denial and dropped-account actual sudo denial outside the policy remain mandatory.
- `harness/homebrew_package.py` is byte-unchanged against HEAD. Its outer SBPL, IPv4/IPv6 same-client positives and specific sandbox denials, private-temp IPC controls, configuration assertions, strict expected subprocess exits, install/test/remove acceptance and retained-original checks remain unchanged.
- All new work is limited to the disposable trusted acceptance host. Pre/post freshness checks are not atomic exclusive DirectoryService creation. There is no retry/adoption/deletion or privilege-check bypass. Failures retain pending state; success must still be demonstrated on each native architecture.

## Verification limits

All three source hashes were checked twice against the frozen author manifest; the unchanged package file was independently compared with Git HEAD. The new/refactored synthetic controls were inspected for valid private-role positives and malformed/collision/membership/kernel refusals. The author's captured 15-test result was read, not represented as an independent run.

No tests were replayed in this review. No native macOS, root/group modification, provider/network/model operation or historical evidence collection was performed. Actual AMD64 and ARM64 private-GID execution, Homebrew nested-sandbox positive acceptance and package install/test/remove remain pending native verification. This does not complete VM, terminal, online-agent or aggregate release gates.
