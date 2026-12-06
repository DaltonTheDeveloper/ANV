# Actual Linux Docker PTY component

Source8d9f6d731e4240fd1277055c197652a2fa6609b0 passes both dedicated native
Docker suites in push run46933264095: AMD64 job143647816400 and ARM64
job143647816589. The 16 raw cases are preserved in117 PTY gzip reports and
reread by118. ZIP digests match. Both runtimes report Docker 28.0.4 on native
Linux. No other OS, VM or WSL2 backend is qualified.

Both architectures execute every row. Geometry changes 24x80 to 40x100 after two
paced queries inside the unchanged 5 s bound.

| Case | Observed outcome |
| --- | --- |
| legacy-edit | client status 0; interrupt, subprocess, edit/Go test; patch applies to separate copy |
| signed-edit | same with signed V2 projection and actual runtime-state prefix |
| detach-live | live guest; client status 1/no patch; exact target exec cleanup-death |
| external-cancel | supervisor cancellation; nonzero/no patch |
| client-nonzero | nonzero/no patch |
| stdin-eof | nonzero/no patch |
| link-refused | exact output-validation refusal/no patch |
| oversize-refused | exact output-copy refusal/no patch |

Every row observes original termios restoration before fixture repair and exact
labelled resource-set restoration. Guest exit status stays unverified. Original
source remains unchanged. Two independent live allocation-event controls bracket
pipe refusal before allocation. Unsafe-output diagnostics prove these negatives
reached export rather than failing terminal preflight.

These are nonzero-detach aborts. The source `8d` harness's hypothetical zero-detach
branch could count preflight pause as export freeze.118 independently requires
exact target exec-start BEFORE final pause BEFORE exact death. Neither actual
report takes that branch. Tighten the production harness before a future
zero-detach claim; portable successful detach export remains unqualified.

Six actual native core/build targets and assembly, both unit/scan jobs, contract,
complete Docker isolation, two normal backend jobs and four publication shards
pass. Full-product completion fails for 80 pending requirements. Current publication
executes 32 scoped cases in 21.81–48.75s under unchanged 180 s/210 s bounds: one push,
not a new two-event 64-case claim. Original failures 115 remain unchanged.

PTY tests use the development build recipe. Recorded AMD64 binary digest:
ace73d66b554ea0184f3bf2df2e7fc8538708e52c28e29b236b59d9e36c422ed;
ARM64: 300650c05b2c326acae996c49a3c20b1cf1ebb568f18be7fdc91c7230b88ed1b.
These differ from native packaged bytes, which118 verifies separately. No
packaged-candidate PTY byte-equivalence is claimed. Use the candidate recipe in
the next full-text workflow. Product reviews113–114/116 and evidence review 117
retain their exact scopes. The full platform/backend/online/package goal remains
mandatory and BLOCKED.
