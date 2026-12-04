# Phase 197 direct-control workflow condition review

No scoped blocker. Compared the current workflow to the exact previously reviewed phase-194 snapshot: the only changes are the two conditions for the direct native PTY tool and network-none empty-auth UI controls. Both remove `steps.ssh_owner_capability.outcome == 'success'`, while retaining `always()`, `!cancelled()` and successful finite-image capability.

These controls use the direct root guard/native controller and need no SSH transport. The existing job still requires online-policy success. All finite image/SSH/provider-auth/model sequencing, subprocess inputs, root environment fences, private/public evidence separation, test/marker/status checks, and false real-model/full-product authority flags remain byte-identical. Their component receipts cannot qualify SSH, an authenticated agent session, or the full product. A separate SSH failure remains a failure.

Validation was static diff inspection only; no tests, receipt replay, provider, daemon, credential or native operation was performed. Actual direct-control behavior remains to be established by native CI.

Current reviewed source: `.github/workflows/reviewed-workspace.yml`, SHA256 `0ead2a981f6ffb4adcd06fee203dbffe2f985c15b2c76f1db6edefe8f9cfce2e`. Previous snapshot SHA256 `f07d3ed0b2d778aa6db892b1f3bddbb718258686ddf7449f5005d3b72d1c40de`.
