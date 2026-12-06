# Authenticated remote Linux coding worker — proposed finite slice

Goal: run the existing signed-projection finite coding loop from a native owner
CLI through a trusted, explicitly configured Linux worker, then return a patch
for manual review. This is a bridge toward macOS/Windows VM use, not proof of VM
provisioning, no-share configuration, WSL2, interactive PTY, online policy/auth,
crash recovery or full-platform completion. All mandatory gates remain.

The new owner path may accept only project-work-changes (signed projection),
with unchanged local signer/snapshot/change-plan preflight, final revalidation
and PatchChanges/write-new publication. It transmits only that verified public
file map, reviewed candidate union, exact immutable image and public argv. No
source tree/home/vault/original/key/socket mount, project environment, inherited
owner stdin or project credential is accepted. Guest programs run only through
the existing fixed Docker or explicit protected Podman guard; no host fallback.

Use pure-Go SSH, pinned exact Ed25519 host key, one dedicated domain-tagged
owner-private transport key, explicit IP/port/user and fixed remote command.
No SSH config, agent, forwarding, proxy, password, host-key enrollment or remote
shell interpolation. The trusted SSH daemon/worker and owner administration are
part of the TCB. Separate transport authentication is never agent/provider or
project authentication. No ANV account/telemetry/cloud dependency is introduced.

The profile and digest retained outside agents bind endpoint/host key, expected
Linux machine/boot IDs, worker binary/config digests and fixed backend. A fresh
nonce and immutable image bind one connection. Before accepting project payload,
the worker validates its private fixed config, self/machine/boot identity,
creates fresh private retained state and runs the same source-free capability
transaction. The host verifies the exact readiness receipt on that connection.
The request then carries a bounded canonical frame, followed by real EOF.

The worker returns only finite guarded results after ordinary checked cleanup;
errors/disconnect/cancellation return no files/status. Durable guest transaction
evidence is retained; resources may already have been cleaned or remain unresolved.
Connection loss proves neither condition. No retry/adoption/restart/prune/new cleanup grant. Use existing owner
session ceiling and caller cancellation; handshake has a separate finite bound.
A fixed protocol stdout is separate from captured arbitrary guest stdout/stderr.
Canonical length frames have per-message byte/shape limits and reject duplicate
keys, trailing input, short writes/reads, bad source/nonce/identity and missing
EOF/exit status. Guest text is untrusted even when encoded.

The host resamples its bound profile/key identity before and after publishing guest output,
then the existing local pipeline repeats authority/snapshot/plan checks and
constructs the manual patch from returned candidate bytes. No patch application.
Actual remote guard positives/negatives must use synthetic data, exact native
backend/binary/image identities and original receipts. Local transport mocks,
loopback and cross-builds are component controls, not desktop VM/native proof.

Before exposing this route, independently review identity binding, key/domain
separation, pre-intake capability ordering, frame/EOF/deadline handling and the
reused guard/patch boundary. Unsupported host/guest setups must refuse.
