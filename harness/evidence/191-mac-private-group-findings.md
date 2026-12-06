# Phase 191: current macOS Homebrew fixture

## Observed current failure

Only current run `47284289764` (source `17cf848`, merge `183a8f53851fc4dcf2958e93a5b61aebd4a928e6`) was inspected. The two small setup artifacts were verified against their API ZIP SHA256 before bounded extraction:

- AMD64 artifact `15817086999`, 4491 bytes: `f964a6ca71be502f44473c8708b39e966732449a294c7f7cc328c9ae8a4b5060`.
- ARM64 artifact `15817431741`, 4524 bytes: `59224fe427103a0a28ffa6e8fed92d0977626a8623a5de2d93b388a17c527778`.

Both passed all 21 root setup commands, the actual Python legacy-kernel group check (`[20]`, UID 36870 AMD64 / 27064 ARM64), and the first 24 dropped-account network/IPC/startup/configuration commands. The following Homebrew Ruby sandbox probe failed before its own Ruby group assertion or install/test/remove:

> Refusing to skip the sandbox: `$HOMEBREW_AVOID_NESTED_SANDBOXING` is set inside another sandbox but you are in the privileged `staff` group; this is only supported for an unprivileged user.

At the exact cached Homebrew commits observed in these two receipts (`5b90e281d4e0c8fbd6ca4d8358276fb305b8d0bd` AMD64 and `f0d978b35cf8803c7f3ac877e051949767470cd1` ARM64), upstream `Library/Homebrew/sandbox.rb` declares `PRIVILEGED_GROUPS = %w[admin staff root wheel].freeze`. The prior sudo-list correction advanced the fixture to this distinct check. Homebrew's refusal remains unchanged.

## Bounded correction

The root setup now creates one freshly named private primary group with the fresh fixture account, using a bounded 20000..49999 GID, instead of `staff`. Native name/GID lookup and the local group listing must both report unused identifiers first. The resulting exact UUID, name, GID and sole fresh-user membership are verified and bound into the root-owned fixture context. These are ordinary pre/post freshness checks on the disposable trusted host; `dscl -create` is not represented as atomic exclusive creation. Collisions refuse without adoption or deletion, and no existing/global group is edited.

The directory allowlist permits only that exact private role and the previously reviewed exact ordinary native roles. `staff`, `admin`, `root`, `wheel`, `sudo`, unknown roles and mismatched mappings refuse. Existing actual UID/GID, legacy kernel supplemental list (exactly the private GID), independent Ruby kernel check, root sudoers query, dropped-account outside-sandbox sudo denial, immutable cache/source custody and outer SBPL controls remain mandatory. Existing printing/sharing roles retain ordinary authority; no zero-group-authority or general host-agent isolation claim is made.

Only `harness/homebrew_fixture.py` and its meaningful synthetic controls in `harness/test_homebrew_package.py` changed. `harness/homebrew_package.py` is unchanged. The 15 focused harness tests passed (0.032 seconds); final Python compilation and scoped whitespace checks passed. The frozen source manifest is `anv191-mac-private-group-hashes.json`. Independent source review found no scoped blocker and matched all three frozen source hashes, including the context UUID-shape check. It read the captured author test output without replaying it. Review: `anv191-mac-private-group-independent-review.md`, SHA256 `d72c4402c7c76f2bbc9d573d39c720a59147ffba82b103e8fa5fd543793bdd30`; review hash manifest SHA256 `6b1571d3be22fdf9c18edc2f4ae935a7f317b35db258705a8319ce97ac8df2ea`. This is not native qualification.

## Remaining verification and prerequisites

No macOS process or privileged command was run locally. This fix is implemented, not natively qualified. Both architectures must next demonstrate the new actual private-GID process and Ruby/Homebrew `avoid_nested` positive path, unchanged negative sandbox/sudo controls, and successful package install/test/remove on the native runners. Unexpected inherited `staff` or other memberships still refuse. Native runner availability is an external prerequisite; this fixture needs no project credential, provider account or real agent credential. It does not complete native VM, interactive terminal, online-agent, or aggregate product release gates.
