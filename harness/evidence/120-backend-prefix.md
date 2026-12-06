# 120 backend addendum: reserved root-directory prefixes

Security review subsequently identified an omission in the earlier review: reserved metadata names were rejected only as complete paths, allowing `ANV-MANIFEST.json/child` and equivalent attestation/case aliases as root directories. The earlier120 report and its hashes remain unchanged; this addendum supersedes its no-remaining-blocker conclusion for this corrected detail.

Independently reproduced on the previous isolated source: all four tested reserved-directory creation paths and both lowercase reserved-directory selected baselines were accepted. Final production validation now case-folds the first path component against both reserved metadata names. The same rule covers create permissions and selected baseline union validation. This closes the prefix gap without changing legacy V1/V2 formats or runtime admission.

Focused isolated Go1.27.4 race command: `go test -race -count=1 -v ./internal/stage -run '^Test(ReviewedChangePlanAuthorityAndAliases|BackendReview120ReservedRootDirectories)$'`. PASS1.116s. Four creation-prefix and two selected-baseline negatives now refuse; an ordinary nested creation positive still succeeds. The three added product prefix regressions pass. Prior-source FAIL and final PASS logs and independent control source are preserved; no broad rerun, shared edits or provider calls.

Final SHA256:

- `internal/stage/changes.go`: `6b964003d341f123c550890cec44d8c563c95bfedcfbb22f367315aaa176be9e`
- `internal/stage/changes_test.go`: `159d28349604d35500da3d0bbdb7df9cb5c23b3085ca11bd8f1a2c5670a5a550`

No remaining confirmed blocker in this narrow corrected prefix check. All prior manual-only, quiescence, native/platform and Engine-absence qualification limits remain.
