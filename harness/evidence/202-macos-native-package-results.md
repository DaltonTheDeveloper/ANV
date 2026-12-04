# Both native Mac package workflows passed

Current run `47336337984`, head `c46e12261cb9177bb97c1969928b2237ca8a5cc8`, native PR-merge source `5842bd21d9633913fea08c8f2290a46f0a1368ef`:

| Target | Native job | Package artifact | ZIP bytes | API ZIP SHA256 |
|---|---:|---:|---:|---|
| Darwin ARM64 | 145052558375 | 15840759756 | 6587041 | d545b5b57a8e47833b56ab59d9bbe440bc68da846fe134409b08ff6671e2693a |
| Darwin AMD64 | 145052559366 | 15843180025 | 7178626 | da75b513d5b30cfea948a3029ac472121af49e45c365c284e1d56352cb809bc6 |

Both native core, owner preparation and Homebrew steps succeeded. Each new artifact was API-size/SHA256 checked once before bounded ZIP listing; only new closed package/pending/setup JSON receipts were read. No workflow binary/archive payload, raw log or historical receipt was replayed. Final reviewed helper `3c2245cf...` and driver `8da3f45d...` match both receipts.

Each architecture records 42 commands, including installation (32), installed binary version (33), local Bundler install/check, actual formula test (38), ordinary `uninstall --formula` (40), and owned untap (42), all successful. No force/dependency-bypass removal flags are present. Final postconditions confirm removed owned keg/tap, unchanged prior formula list and retained synthetic originals/metadata. All required sandbox/network/IPv4/IPv6/private-IPC controls pass; the actual outside-policy sudo attempt exits 1 on both architectures.

ARM's private UID/GID/kernel list is 31240; Intel's is 36348. Both installed binaries are exactly 0555, owned by the private UID/GID, with one link. Native runner observations identify their actual target architectures with no translation. Intel's distinct pinned Homebrew `5b90e281...`, exact Ruby-version conditional, locked 11-gem closure and Bundler 4.0.16 are now natively exercised; ARM uses pinned `f0d978b3...` and Bundler 4.0.20.

Both exercised `FETCHED_PINNED_OFFICIAL_CORE_ARCHIVE`, followed by actual unprivileged CoreTap resolution to the separate read-only snapshot and exactly 8757 names with the pinned digest. Official commit `f2d9d6244ec2dd8a321ceafb794f1a0c8ed2a246`, archive SHA256 `e3c0054aa74bfa36f442b38eba7c0ed3da2b6155b885cb4952dfc38a7e3926df`, tree SHA256 `4b91463ff2034d956bc6c2608dab93b21e000b4e1e60b74da95543d5a5f2c6f5` and name SHA256 `271bded5df636005c5a1e7b309c56829097d6b82058a5c4b90bb15ee7ba7e28f` match both native receipts.

ARM's original core cache was absent. Intel's existed at `a18de1aa60a07cc0b90be90c00ffffa6a7a787bb`; it was inspected, correctly excluded because it did not match the immutable selected pin, and left untouched. The optional exact-pin cached-tree reuse branch remains implemented/unit-reviewed but not natively exercised by these two runs. Locator checks retain their documented scope: they detect identity changes between commands and do not claim continuous alias-race prevention.

This resolves the actual Mac package prerequisite chain through normal uninstall/untap on both architectures. The receipts explicitly classify this as `ACTUAL_NATIVE_LOCAL_HOMEBREW_COMPONENT_ONLY`, with `full_product_completion: false` and `publication_authorized: false`. Online application coding, credential-isolation acceptance and aggregate release gates require their separate results. No product-completion, merge or publication claim is made.

Structured closed summary: `anv-c46-macos-homebrew-both-native.json`. Parent owns GitHub updates and commits; no repository mutation was made during this inspection.
