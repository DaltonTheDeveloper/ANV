# Fresh diagnostic app failure

Source `e38d040483ab8e8410ffd7b6fa65f23854b88839`, run `47618520346`,
job `145984066004`: public-image build passed, ordinary-owner harness failed,
and the single public artifact uploaded successfully.

Artifact `15974242388`: 1811-byte ZIP, SHA256
`48df827cbdb31e5f1f4349a7714e3404915220a213de7827e263e41e9684e510`.
Its sole member `public-trusted-application-acceptance.json` is 5805 bytes,
SHA256 `94da2e06622182aee5358bf08fafcda4e0defceb3c20bb805ba1652fe8fbdf1a`.
Source/API pins, ZIP/member bounds, closed schema, booleans, ordered command
statuses/hashes and optional diagnostic enum/type/domain fields were verified.

All 16 commands before `selected-a-run` completed 0 with empty stderr, including
ordinary-owner import, explicit app-role installation, description/profile and
the A plan/review/approval. The first A run completed with owner exit 1, zero stdout
and 269 stderr bytes, SHA256
`48988bdf5bb2c953bde99ed220b491c55909daff27b94433ff4a3304eae697cd`.
No case was accepted and the native overlap control was not reached.

The exact closed refusal hint is:

```json
{"kind":"anv-guarded-application-failure-1","client_stage":"result-frame","stderr_seen":true,"worker_stage":"application-run","guard_stage":"retirement-removed"}
```

Reconstructing the fixed enum-only diagnostic line plus the existing generic
refusal matches both 269 bytes and the recorded stderr hash. No raw stderr was
read. These are failure-tag observations only; they grant no Ready, unlock,
selected-value delivery, app launch, currentness, retention or cleanup proof.
There is no isolation or full-product qualification, model or provider call.

Root and backend author received the concrete stage before any edit. Source 663
failure evidence remains untouched. No old artifact, private/raw stream,
archived SDK/image/source payload, resource cleanup or rerun was inspected/performed.

Exact public summary: [216-trusted-application-diagnostic-result.json](216-trusted-application-diagnostic-result.json), SHA256
`7759761b9a08edda67a84b26712413c0cfe400f48ba6e3eb56f47aa681898593`.
