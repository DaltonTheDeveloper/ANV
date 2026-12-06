# Fix the first real workflow blocker

The isolated kernel test in [run 47274279215](https://github.com/DaltonTheDeveloper/ANV/actions/runs/47274279215) identifies the current Linux failure: nftables 1.0.9 removes a redundant `meta l4proto == tcp` expression when a rule already matches a typed TCP port. The strict ANV comparison then refuses the readback. The [original small artifact](188-native-nft-kernel-failure.zip), [log](188-native-nft-kernel-failure.log) and [source/run pins](188-native-nft-result.json) retain the observed result.

The correction generates the equivalent typed IPv4/TCP rules directly. Unknown rule fields, extra expressions, changed address/port/protocol/state/verdict and missing rules must continue to refuse. This is a compiler representation correction, not permission to ignore policy differences. The captured real readback and 15 nonvacuous semantic mutations pass focused race tests. The strict comparator is unchanged; the owned kernel fixture now covers guest, blocked-host and active-host rule shapes. Actual kernel and full network acceptance must pass before the real Codex job can read the designated Actions secret.

The complete ordinary-owner real-agent scenario has not passed. The model job has made no provider call in these two runs. The next acceptance must show install, synthetic dotenv import with retained original, signed public projection, actual agent editing/testing, reviewed patch, fresh offline guarded retest, project credential controls and exact cleanup.

In parallel, the same driver is being adapted for native macOS/Windows owners using the pinned Linux worker. The macOS fixture now records bounded names and GID roundtrips before rejecting unknown directory memberships; no additional group is admitted from a numeric guess or a file-read probe. Required external VM/runner/account setup remains separate from unfinished code.

All 80 completion gates remain unchanged and pending. Release remains BLOCKED; same branch and draft PR #2, no merge or publication.

Local verification: `go test -race ./internal/guard -run '^TestOnline' -count=1` PASS (1.258s). Native root tests explicitly skip locally; this result is not a kernel or full workflow pass. The actual captured-fixture regression failed before the compiler correction and passes afterward; original local before/after logs are retained beside this report.
