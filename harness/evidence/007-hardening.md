# Post-implementation hardening — 2026-12-01

The author identified a cleanup gap: create could be interrupted after daemon
acceptance but before returning the ID. Each create now has a random known
transaction name/label, checked before cleanup; unrelated containers are never
removed. Cleanup failure reports failure. Daemon disconnection can still require
owner inspection for late/orphaned transactions; no infallible cleanup claim.

make verify passed locally with Go 1.27.4. The real rootless Docker matrix passed
including the signed synthetic run. New TestRealCancellation confirmed the probe
printed started, cancelled a two-second running operation, and checked that the
labelled container set returned to its prior state. Unit runs skip this case;
make verify-isolation supplies the actual immutable fixture and executes it.

The parser now rejects NUL, CR and invalid UTF-8 in comments as well as records.
A bounded two-worker fuzz campaign passed: 56,848 executions in about 11 seconds.
This is a short campaign, not exhaustive fuzzing.

GitHub Actions verify run 46593625479 passed for source revision
a45cd5ded44e8533398c30cb491d9b8e5e496608:
https://github.com/DaltonTheDeveloper/ANV/actions/runs/46593625479
That hosted result predates the new cancellation/parser changes. New HEAD must
be checked separately. Independent review remains pending.
