# First native trusted-application failure

Source `663f2c58f4b1a108c2eeaabe862e5dd78b3cc414`, run `47615735606`,
job `145975352482`: public images built successfully; ordinary-owner harness
failed. This is **REFUSED_NO_QUALIFICATION**, not application or isolation proof.

Artifact `15973466177` is exactly 1738 bytes with ZIP SHA256
`18013d0c97cc4b7a854f7122ad9297477761b37eee427e439a9badedc6aceaba`.
The sole bounded member is `public-trusted-application-acceptance.json`, 5627
bytes, SHA256 `d5dab2f6dec646e6bfbea30d09470ed24ec6722fd14258ebed659ca248659c09`.
API source/size/digest matched before member reading. Duplicate keys and unknown
fields/types/command order/status/stream hashes were strictly checked.

All sixteen preceding host commands returned 0 with empty stderr, in order:
application image inspection, agent image inspection; owner UID/GID/groups;
vault initialization, unlock generation, owner authority initialization, import;
application transport key; root application-role installation; administrator
description; owner profile; selected-A plan, ASCII review and approval. The
ordinary owner was UID/GID 1001. These are setup/command completion facts only.

The first failing fixed phase is `selected-a-run`:

- host command completed with exit 1;
- stdout 0 bytes, SHA256
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`;
- stderr 75 bytes, SHA256
  `d2623ae9d4b6bd7d1ff354852259a03bf0f2768507d3affccb43830ad62abe3b`.

The stderr length/hash matches the existing fixed generic refusal constant;
no raw stderr was obtained. There was no completed footer, accepted case,
known application-false classification or native overlap-control result.

Fresh synthetic project values and keys had been created; ordinary import used
the unlock file and the owner signed the plan. No provider/model was involved.
The public receipt cannot determine whether the failed application run reached
Ready, opened its lazy unlock file, delivered selected values, launched the app
or completed cleanup. Post-run original retention checks were not reached.
Neither missing output nor exit 1 grants any cleanup/recovery or isolation claim.

The failure/source freeze was preserved and root/backend author were notified
before any edit. No rerun, ARM dispatch, private/raw stream, source/SDK/image
payload or extra artifact was inspected.

Full ordered public command metadata and hashes are preserved in
[215-first-trusted-application-native-failure.json](215-first-trusted-application-native-failure.json), SHA256
`8b9e19e8b41a554be710df0ae1204677030d375427d6a191a63c0ac4af8151d0`.
