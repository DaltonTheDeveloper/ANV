# Bounded live-publication implementation review

Final bounded result: the confirmed initial cleanup-ownership finding is fixed and independently retested; no additional confirmed main-implementation defect remains in the reviewed source. Native fault and timing qualification remain pending.

Reviewed the initial isolated snapshot `/workspace/scratch/anv-live-publication-review-9n0gnplu`, based on `46cf61e2b6ac4a78dfba9d61b929959e232ec65f`, with only the three new/modified main implementation files copied over that baseline. This review does not qualify the separately added actual fault fixture, native behavior, performance, provider ordering, recovery, barriers, or public Work admission. No shared files, provider resources, network, privileges, commits or pushes were used.

## Confirmed initial finding: substituted-handle cleanup ownership

The initial `fail` and `close` discard `g.live` before closing the mutable `g.session` and `g.j`. In a file-only isolated control, replacing `session.data` with a separate reviewer-owned file is correctly rejected by `liveMatches` and publishes no record, but `fail` closes the substituted file and leaves the originally sealed data file open. The product association test helper explicitly closes its saved original data file during cleanup, masking that ownership outcome. This is a bounded defensive resource-ownership defect under an internal substitution condition already exercised by the product negatives, not a demonstrated externally reachable substitution or escape.

Control: `anv-live-publication-original-handle-control.go.txt`; log: `anv-live-publication-original-handle-control.log`. It passed under `go test -race -count=1 -v ./internal/guard -run '^TestReviewerLivePublicationSubstitutedDataCleanup$'` in 1.060s, confirming original-open/substituted-closed after refusal. Recommended correction: release the original captured owned handles, avoid releasing foreign replacements, and prevent repeated failure/close from falling back to substituted fields after the seal is cleared. The existing full native path can itself close a session on failed held validation; the control is deliberately limited to the explicit invalid-association publication path.

## Main implementation observations

The seal is constructed from the original live capture and installed only after the existing native-start metadata publication and full native postcheck succeed. The retirement locator is copied independently; the seal checks exact journal/API/session/data/lifetime/Parent associations, recorded binding/CID/native metadata, derived names and mount path, acknowledgment flags, and excludes recovered/blocked/poisoned/closed/candidate/cleanup states. Exact pointer identity is not by itself a current-custody assertion: fresh full journal replay, full binding and held checks remain on both sides of local IO.

Only the eight exec/pause/unpause events use the new local publisher. Allocation, start, export and cleanup authority are not expanded. Full `current`, `native`, and ordinary `publish` function text is identical to the pinned baseline; the product AST/hash control also verifies unchanged full/native/action-call ordering after normalizing only the local publication method name. No deadline change, provider read cache, resumed session or recovered admission was introduced. Full gates remain before mutating request bytes and before useful return; a terminal ACK alone does not produce a successful result after a failed postcheck.

Removing redundant resource HTTP snapshots around local journal IO changes sampling, not the authority of a local file append. Continuous provider-state stability between full gates is not established. Actual state-change during publication, failed-post-ACK result withholding, original-session lifetime failure, real request ordering and elapsed-time qualification still require the separately owned native fixtures.

## Verification and limits

Intended Go 1.27.4, `GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1`; inherited `ANV_*` variables removed. Product targeted race command `go test -race -count=1 -v ./internal/guard -run '^Test(PodmanLivePublication|JournaledPodman|V2ProviderProtocol)'` passed in 7.474s. The synthetic associations deliberately cannot pass real service/binding/held checks, so these tests do not provide a native positive control. The original full-function comparison is recorded in `anv-live-publication-original-full-functions.json`.

Initial source SHA-256 values:

- `podman_live_publication.go`: `50a2db9a628325e60ca6eff3432843ca892fbd33fae6c360dcf3bd9334e98d08`
- `podman_live_publication_test.go`: `fc7cbe2370c606dc208c27260765dc935203bb05831e3c398d9262131aca7f96`
- `podman_provider.go`: `b6a38e4bd90b5b44193e79a3ed2637a66ad128b73681538ba8b0b68cdf32e7d8`

## Corrected final snapshot and independent retest

Reviewed `/workspace/scratch/anv-backend-live-publication-final-sr4_o57n`, still based on the pinned `46cf61e` source, with the same three main implementation files refreshed. The new independent `owned` association retains the original capabilities after `live` is invalidated. `closeLocal` rebinds the ordinary session/journal pointers to the original owners, marks the original session and ownership bundle closed, and releases only the captured lifetime/data/Parent/journal. Repeated cleanup uses the retained closed ownership bundle and cannot fall back to a replaced field. The live association must be that exact original ownership object and must remain open. Before successful native-start admission, ordinary fields retain their original ownership role.

The product six-case closure test exercises data, lifetime, Parent, session, journal and missing-seal substitutions. The independent fixed control additionally checks refusal and direct close, verifies the original temporary file is closed and the substituted file remains open, and repeats failure/close. A separate independent control changes the seal locator slice and confirms recorded metadata does not alias it and publication refuses without advancing. Both use temporary files and synthetic inert metadata only. These controls address the detected local ownership path, not arbitrary private-field mutation during an unrelated full native call.

Final command `go test -race -count=1 -v ./internal/guard -run '^Test(PodmanLivePublication|JournaledPodman|V2ProviderProtocol|ReviewerLivePublication)'` passed in 7.757s. Preserved independent source: `anv-backend-live-publication-fixed-handle-control.go.txt`; result log: `anv-backend-live-publication-final-component-tests.log`. The full-function equality comparison was repeated successfully after the correction; current shared source hashes also matched the isolated reviewed final copy.

Final main source SHA-256 values:

- `podman_live_publication.go`: `a759ef8a3157e1e67eac73b3b158f61595896eb0a90e1667796d183701598dec`
- `podman_live_publication_test.go`: `f14e988a7a2e37ec2a5bbe4d96bf75e1da7d5da6e7acbf20c74855a216d581ca`
- `podman_provider.go`: `febc7254b0a8c96e21aa7ae95ede8433edc522b76af87c39d177c8929606ed6b`

The exact initial/final source and control/log hashes, toolchain and snapshot paths are preserved in `anv-backend-live-publication-review-manifest.json`. The actual acceptance fixture and harness are separately reviewed and were not copied into this main implementation snapshot. No six-platform native claim, performance claim, new provider-order qualification, barrier/recovery/public Work authority or full-product approval follows from this review. Existing failed native attempts remain failed.
