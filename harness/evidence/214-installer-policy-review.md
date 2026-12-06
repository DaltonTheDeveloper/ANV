# Installer application data-key policy addendum

Verdict: no confirmed blocker in the newly tightened `application_keys` prefix/reserved-name policy and corresponding negative controls. This addendum supersedes only those two policy/test portions of the prior installer review (installer 308703c8, tests 50252a97); it does not repeat or extend its full lifecycle, SSH, role-schema or native qualification scope.

Current source:

- packaging/install-worker.py: e3c802344ca95b1349d6c22d07fe6ca6e8050c6af1b3e10596336ca928b010a3
- packaging/test_install_worker.py: 19ab400ba44937f66c5476f70c4ac0a3ae39e3076399c05cd40c0f8e797324c8
- internal/applicationapproval/plan.go dependency: ee1fdcc99d8fc82ce6d6bfd0185f53150ee3ea943e8364c5e2adf87b41e112a7
- internal/applicationapproval/wire.go dependency: 662e7dbf97c048754f582ef65f2063c184de162957b847bd1fb4e2d03439a805

The Python AST literal prefix tuple equals the Go DataKey prefix list (22 entries); its reserved set equals the Go switch (45 names), including libc, locale, resolver, loader and language/config controls. Case folding is applied before the deny checks, while the accepted-name grammar remains ASCII `[A-Za-z_][A-Za-z0-9_]{0,127}`. Both routes require 1..128 strictly sorted names and case-insensitive uniqueness. For accepted ASCII names Python ordering equals Go string ordering. The CSV length envelope does not exclude any legal 128-name list and extra commas/aliases/overlong names still refuse. Only application-role parsing invokes this function; coding defaults and the role schema receive no change from this tightening. The documentation SHA remains prior-reviewed 253fbfea4f019df48c8b48bcafde41d515ea018e57c5c5433325fc520c01feb7.

Independent validation used exact copied current sources: AST/source equality of both policy lists and grammar, 210 inert policy checks (every reserved/prefix family in case variants plus accepted boundary names and duplicate/order/count/length negatives), and only `test_application_role_requires_explicit_public_approval_and_refuses_mixed_modes_before_io`: PASS 1 group / 0.018s. No prior full suite, package artifacts, root/admin commands, service operations, application, provider or native guarded execution was run.

The dependency hashes currently match the frozen bootstrap snapshot 9126cf01. They are a point-in-time association, not an authorization to freeze backend-owned code. Root must recheck the final shared-policy snapshot when composing the application path; native application and aggregate completion remain unqualified by this policy review.

Exact copied sources, focused test log and manifest are adjacent. source-hashes.json SHA-256: 0e8347ce5319219790da31da09ca695443b63de9127b26c958a3b358c728de19.
