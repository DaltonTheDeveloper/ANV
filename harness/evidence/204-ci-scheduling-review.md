# Retire superseded automatic PR runs

All nine workflow concurrency groups already include workflow name, event and ref. Their only change is `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`. A newer automatic run can retire obsolete same-PR/same-workflow work instead of consuming hosted runners through another complete baseline. Each current commit retains every existing job, case, deadline, permission and completion gate. No prior result is silently adopted as current evidence.

Independent mac_fixture review found no scoped blocker: manual dispatch and main push evaluate false and occupy separate event/ref groups. A PR update cannot cancel the active manual coding/UI acceptance. GitHub still keeps at most one running and one pending run per group, replaces older pending work, and gives no FIFO guarantee or priority for manual runs. Running manual/main protection is not a guarantee that every queued dispatch will execute.

Cancellation can interrupt fixture-local cleanup and artifact/poststep capture. A canceled or partial run is nonqualifying and establishes no exact retirement, restoration or product result. All declared runners are hosted disposable fixtures; the real provider/auth job is dispatch-only. No external cancellation request was sent by this change.

Verification: exact reversible one-line substitution in each of nine files; all other workflow bytes unchanged. No behavior-mirroring test or historical archive replay was added. Native/systemd installer implementation and actual current UI acceptance continue separately. All80 aggregate product gates remain pending; no merge/publication.
