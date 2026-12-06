# Independent root189 integration review

Read-only review of the seven exact paths in the adjacent manifest. Driver/platform-probe implementations and the new guard image-capability test are separate review scopes. No production or fixture source was edited by this reviewer.

**Final verdict:** no remaining concrete blocker found in this bounded integration scope. The initial new image-preflight shell invocation did not explicitly require its named PASS/marker; Go permits an empty test selector to exit0. The current test existed and matched, so no runtime bypass was observed, but the intended mandatory execution was not separately enforced by its log. Final source now requires the exact PASS line and image-preflight marker and refuses any SKIP/FAIL, after the successful process, before secret staging.

## Boundaries and workflow inspected

The six native matrix entries retain their existing core step and add ordinary-owner installation/import/signed-projection preparation against that produced native binary, with the exact expected owner OS/architecture passed explicitly. The selected Windows executable has its native suffix. `--prepare-only` returns before real image/auth/remote requirements; it does not create a real-agent acceptance claim. The new artifact pattern contains only online-agent.json and checkpoint.json. Those reports carry fixed stage/facts and command stream hashes/counts; raw private streams, owner roots and provider files are not added to these uploads.

The real-image job still depends on online-policy and explicit attested manual invocation. Its new public preflight occurs after public-only image construction but before the only provider-secret-bearing step. The public helper branch returns before the designated environment lookup and creates only a new mode0600 public policy. The root test receives a scrubbed environment with the immutable image, explicit policy and public evidence directory. The public capability log is from synthetic/source-free controls; no real authentication or model result is supplied by this step. Failed, missing or skipped preflight prevents later secret staging.

The same public policy builder and exclusive writer are reused for the normal opt-in path. Missing account readiness still returns before DNS/key creation. Key syntax is not a spending-limit or separate-account proof; the owner attestation remains explicit. The three new verify.yml registrations run the actual portable acceptance, boundary-path and public-input test modules; no existing test/gate is removed. Completion SOURCE_PATHS now includes the new test/platform/ACL dependencies and .gitattributes.

The .gitattributes delta marks only the exact online-nft-1.0.9-synthetic.json fixture as -text, consistent with the existing byte-pinned fixture policy. It preserves committed bytes under Windows checkout conversion instead of changing the fixture hash or accepting different bytes. Its attribute policy is now included in completion source provenance. Fresh native Windows proof remains pending; this review does not reinterpret the existing native failure as a pass.

## Actual checks and limits

Four new public-input tests pass locally (final run4/4 in0.019s), including no provider-environment read, nonpublic/unbounded policy refusal, no overwrite and missing-account-before-DNS behavior. A separate unprivileged writer control under umask0 verified exact mode0600, exclusive refusal and retained original bytes. Python compilation passes. All three YAML files parse; exact matrix coverage, two-file upload scope, preflight-before-auth ordering, required marker predicates, source paths and single exact -text rule were checked from parsed/current source.

No real credential, provider/model request, root/daemon/firewall operation, native Windows/macOS execution, application execution or historical artifact replay occurred. Actual image capability, six native owner preparation and full online developer workflow results remain separate pending acceptance. No full-product gate was changed or qualified by this review.
