# Qualified internal API observations

This internal component supplies API-policy snapshots only. It adds no public
probe, mutation, journal ordering, recovery, Work admission or cleanup authority.
Read [the provider gates](PODMAN_V2_PROVIDER_GATES.md) and early review089 before
joining these values to any action. All complete-scope release gates remain pending.

Unknown is zero. Errors discard every partial snapshot. Only a qualified initial
404 with unchanged independent binding yields API Absent. Present requires a
positive exists, strict inspect, another positive exists and final binding check.
Any mixed sequence, malformed response, policy mismatch, unavailable/changed
binding or deadline error returns Unknown. No retry, list, generated-name adoption,
stderr interpretation or fallback is performed.

The explicit owner-selected API is bound before/after to the current native
service, boot, protected profile/graph, immutable image and transaction. Container
targets are full canonical IDs only. Volume name and mountpoint are derived from
the transaction and independently protected provision; returned metadata cannot
choose an endpoint, runtime, profile or path. New operation variants are only GET:

| Resource | Fixed route |
| --- | --- |
| Container exists | `containers/FULL_CID/exists?external=false` |
| Container inspect | `containers/FULL_CID/json` |
| Work volume exists | `volumes/anv-work-TX/exists` |
| Work volume inspect | `volumes/anv-work-TX/json` |

The authenticated same-request Unix socket, no proxy/redirect/compression, 16 KiB
headers, 64 KiB response and 10-second request bounds remain. The whole observation
also has a 10-second context. Body-bearing 200/404 responses require one supported
JSON Content-Type; every Content-Encoding value is refused. Native 204 requires no
JSON type and no declared payload. New exists404 qualification requires exactly
the native cause/message/response fields, exact numeric404, route-specific cause
and bounded nonblank message. The message is not an identity token and is never
matched by substring or printed/persisted. Existing lifecycle interpretation is
unchanged; the stricter interpretation is closed to new read operations.

The unchanged created-state gate and new state validator share only static policy.
The new validator additionally requires exact generated Name, fixed sleeping
workspace, image/CID/label/mount/runtime, clean Env and existing isolation/resource/
no-restart/no-health requirements. It uses explicit state tuples:

| Inspect state | Running | Paused | PID declaration |
| --- | --- | --- | --- |
| created | false | false | 0 |
| running | true | false | canonical integer >1 |
| paused | false | true | canonical integer >1 |
| exited | false | false | 0 |

Restarting/Dead must be false, Error empty, and OOMKilled a boolean (true is
allowed only for exited). Initialized/stopped/stopping/removing and unknown layouts
remain Unknown. A declared PID is never a native process identity or signal target.
Allowing running/paused/exited here does not weaken created-only admission.

The returned owned inspect bytes describe that middle response. Positive endpoints
do not prove a stable current state. Named volumes can be removed/recreated with
the same metadata between reads, so these values cannot prove original generation.
Native Parent/locator custody, task retirement and a separately qualified
no-further-action barrier remain mandatory before any future cleanup. API absence
is neither external-storage absence nor process/mount retirement or memory erasure.
Never DELETE on Absent or retry a prior unknown DELETE from Present alone. Inspect
may internally synchronize daemon metadata; read-only means no explicit mutation
endpoint, not a guarantee of no internal daemon effects.

Local wire/sequence/state tests and the pinned old/new create validator's 3355-case
comparison are separate from native proof. The disposable native Linux fixture
records exact successful synthetic inspect bytes and safe error-schema summaries,
with serialized GET/header traces. Its explicit administrator controls stop only
its own fixed container after controller data-handle closure, then delete it once
between reads to require Unknown. Stop uses native `timeout=0` (clarification089),
and actual exited metadata is still required. A distinct wrong-label work-volume
control tests refusal/no adoption and checked one-time nonforce cleanup. These
administrator controls are not observer/recovery fallbacks; provider ordering,
native isolation/late-action qualification and full VM/WSL2/online gates remain
separate. At5a7e45e, six actual native core suites pass twice and actual rootful Linux
amd64+arm64 fixtures pass twice, with all18 aggregate checks and17 API phases.
Exact synthetic inspect bytes, safe error summaries and fixed GET traces verify
in091/092, along with12 ZIPs and all six native build pairs/cross-run binaries.
The original created gate matches its pinned predecessor across3355 cases on
every target. Review090 records the corrected empty-trace evidence gap. These
results qualify only the internal API snapshot component. Full provider
ordering/barrier/recovery/Work and all VM/WSL2/online gates remain pending.
