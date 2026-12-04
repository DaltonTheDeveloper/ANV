# 185: explicit remote setup and original native Git failures

Pulled first; read mandatory agreement/handoff/final report/gate; changed completion
contract first. All80 gates and every other contract field except current progress
are unchanged. Same branch/draft PR #2; full cross-platform product BLOCKED, goal
active. No merge/publication/force push or owner-deferred runner/account decision.

## Usable explicit owner setup

`remote-describe /etc/anv/remote-worker.json` is a root-only native Linux admin
operation. It uses the existing native-private canonical config, held actual
/proc/self/exe image/machine/boot identity, private state-parent check and repeated
config/native identity checks. Checked close/context failure withholds output.
It emits a distinct bounded canonical public description; no state allocation,
backend/SSH/network call, host-key discovery or secret-key read is performed.

`remote-profile NEW_PROFILE KEY ADDRESS USER HOST_KEY DESCRIPTION DESCRIPTION_DIGEST`
uses explicit owner-private regular files and independently trusted admin digest/
host-key input. It ignores stdin. Strict description domain/canonical shape,
endpoint/public fields and dedicated transport key domain are required before
exclusive private profile publication. Write/sync/close/reopen, actual key identity,
profile and description identity/digest resampling precede its digest-only output.
Failed output is retained and never overwritten/adopted. No automatic rebind,
TOFU, account, capability or agent-auth grant. The existing profile pins image
indirectly via config SHA; later work still supplies its explicit image argument.
Reboot/update/config/key changes require deliberate new setup.

[Runnable usage and exact trust limits](../../docs/REMOTE_WORKER.md).
Go guard/SSH execution and backend policies are unchanged. This is an implemented
setup component, not desktop VM/no-share/WSL2, PTY, online or full recovery support.

## Reviews and verification integration

[Early design review](185-early-review.md), [original findings](185-backend-initial.md)
and [final eleven-source review](185-backend-final.md) with
[hash manifest](185-backend-final.hashes.json) are preserved. Two real integration
gaps were fixed: the new component flag was not consumed by offline inspection/
primary assembly, and Python's Windows description file lacked the explicit
protected DACL/current owner required by production securefs. Readers now demand
exact True, reject missing/False/integer values and carry six target records.
Windows uses the existing checked native protection script; privateRead is not
relaxed. [Exact initial/final deltas](185-review-fixes.diff.json) preserve the
original source gaps; reports distinguish static analysis from native failure.

Native-core now requires the new Go positive/refusal groups to actually pass,
then tests the exact packaged CLI's bad-digest refusal/profile creation/digest/
no-overwrite/key retention on all six native targets. The root Linux CI regex
keeps existing cases and adds mandatory actual held-self description, changed/
replaced config, changed identity, public state, noncanonical input and cancellation
refusals; no worker state may be allocated. Both existing and new root markers
are required. Local non-root skips cannot satisfy that CI step.

Author actual checks: full `go test -race ./...` PASS (new remotework2.686s,
cmd/anv output in [original log](185-author-race.log); unchanged packages may be
cached); `go vet ./...` PASS [empty log](185-author-vet.log). New Go profile and
CLI tests pass; root description is explicitly SKIPPED at local UID1000, pending
actual Linux-root CI. Python native-inspection10 PASS7.414s, completion12
PASS1.200s; compilation and diff checks pass. No macOS/Windows/root execution ran
locally. [Actual newly compiled local Linux AMD64 CLI](185-author-local-cli.json)
passes bad-digest refusal, profile creation/digest, retained no-overwrite and
non-root describe refusal. It is an uncommitted implementation build, not a
source-matched six-target release candidate. No network/backend/project secrets.

Reviewer independently ran focused race groups,12 owned-file cases including
rehashed invalid fields/hardlinks/byte-identical key+description replacement,
captured old/fixed reader mutations and primary assembly exact-flag controls.
Original [Go control source](185-review-setup-controls.go.txt),
[log](185-review-setup-controls.log), [reader controls](185-review-reader-controls.py),
[reader observations](185-review-reader-controls.json) and
[assembly log](185-review-assembly.log) are retained. No concrete scoped blocker
remains; fresh six-native/root/backend acceptance is not manufactured by review.

## Original macOS failures and narrow correction

Run [47261724903](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47261724903),
source84c95bee07b1360a2c7cb3c5d8fac7b9cf68c4e9: Windows/Linux both architectures
SUCCESS by API; both macOS FAILURE and assembly SKIPPED.
[Status](185-native-status.json). Other full native payloads were not replayed.
Both tiny original setup ZIPs verify API digest/size, single regular bounded
member/EOF, exact five staged source blobs and actual checkout
37e6789e5b0aabf3bd31c20956ac2e3f8f417d45, full tree
36037d5da712927b20c8e645ef767eb2cdd27a0a equal to head84.
[Pins](185-original-homebrew-pins.json), original
[AMD64 ZIP](185-original-homebrew-setup-amd64.zip)/[commands](185-original-homebrew-setup-amd64.jsonl),
[ARM64 ZIP](185-original-homebrew-setup-arm64.zip)/[commands](185-original-homebrew-setup-arm64.jsonl).

Both eleven-command receipts end at clone exit128: file:// upload-pack refuses
dubious ownership of the installed cached .git directory. Cache copying, fresh
account setup, dropped-user native policy and package operations were not reached.
This is a different earlier fixture failure from source90's nested sandbox error.
Neither failure nor any retained partial prefix is erased or adopted.

Command-line safe.directory is not inherited by upload-pack. The fix creates one
fresh root-private fixture Git config containing only the exact fixed cached
repository and .git paths, used only for the sandboxed local-file clone. It
records config SHA; original global/system config, installed source ownership,
outer PROFILE, no-local/no-hardlinks and later checks remain. No wildcard or
ownership-check disablement is added.

[Bounded security review](185-security-review.md) and
[exact helper hash](185-security-review.hashes.json) find no scoped blocker.
The [independent three-control reproduction](185-review-git-controls.py) and
[log](185-review-git-controls.log) establish command-only128, dedicated config0/
exact copied bytes/no shared objects or alternates, and unlisted repository128
with unchanged base environment. [Author control](185-author-git-controls.json)
also passes. These use Git's synthetic GIT_TEST_ASSUME_DIFFERENT_OWNER flag only
in local tests, not production or actual root/macOS ownership. Actual native
clone/account/Ruby/sudo/profile/install/test/remove repair remains pending.

## Next actual prerequisites and required product scope

Use the same native-core workflow on this branch, with real six native runners
and its explicit Linux-root and disposable macOS fixture administration. The
existing [package prerequisites/invocation](../../packaging/README.md) remain;
missing cache/user/native policy facts refuse, with original setup receipts.
Do not duplicate runs merely because they are queued. Require successful actual
producer0 and original exact-source payloads for any acceptance claim.

Continue common native/desktop VM/no-share/WSL2 setup and recovery, full PTY/
cancellation, enforced online network policy and separate limited actual Codex/
Claude/generic authentication, trusted application env injection/faults, final
packages/repro/full positive-negative attack matrix and independent final review.
All80 mandatory aggregate gates remain pending; Linux subsets and these setup
components cannot complete them. Runner/account choices for broader scopes remain
owner-deferred. No defensible full-product date is established.
