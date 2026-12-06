# Initial native forward prototype failure

At4b7e983, all four actual rootful Linux amd64+arm64 push/PR jobs failed inside
the combined lifecycle Go test. The prior18 aggregate checks/17 API phases/14
terminal commands completed; the new forward helper did not return a result.
Durations180.00/180.03/180.00/180.01 seconds match the shared180-second context,
with different late failure positions (first/second command, export, unpause).
The generic errors do not reveal which native check or context read failed.
Do not retrospectively label a native invariant or claim the correction passed.

[Proof097](097-initial-failed-native.json) verifies all four downloaded failed ZIP
SHA-256 digests and exact-source-tree report copies. Full managed reports and
normalized job logs are retained beside it. Unmanaged discovery passed; managed
qualification is false. The failed source's original lifecycle_pending retained
the synthetic profile. No new-forward ordering/cleanup/recovery proof exists.

Independent timing review097 finds cumulative shared-budget exhaustion strongly
consistent, without diagnosing it or excluding cancellable IO/daemon blocking.
The corrected driver requires two separate anchored Go tests, each with the same
existing180-second context and210-second process cap. It records their distinct
reported PASS durations and validates the new same-service binding/derived TX.
No production request, context, static-policy or native-custody check is weakened.
The split initially lacked forward_pending; that unpublished harness regression
is fixed. Pending forward results now force retention and cannot be adopted or
removed by generated name. The serviceNone root-removal branch also preserves an
already-false cleanup decision. These are test-only changes, not action barriers.

Review096 separately found three accepted malformed evidence traces: omitted exec
inspects, late preflight GETs and a previous ACK close/directory-sync after the next
POST. Those now reject, along with six narrower controls. Run the portable
synthetic parser checks with:

```sh
python3 harness/evidence/096-validator-regressions.py
```

The failure-only Go diagnostic preserves known published metadata/trace before
test temp-directory deletion, with explicit incomplete/no-authority flags. It
does not preserve partial/unpromoted disk files or implement future crash-fault
evidence. Full same-source native rerun and all crash/lost-reply/late-action/fault
matrices remain required. Goal ACTIVE; all80 full-product cells pending; release
BLOCKED. No merge or publication authorized.
