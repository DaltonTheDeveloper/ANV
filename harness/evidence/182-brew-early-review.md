# 182 early private-IPC fixture review

**No inherent blocker to the narrowly scoped exception, subject to native proof.** Design-only review of the proposed one-file administrative fixture change. No macOS/Homebrew/sandbox/network/provider execution, implementation edit or new agent. Parent reports original181 failures at private Unix-socket bind; that failure and cached Homebrew sandbox.rb syntax were not independently replayed here.

The fixed allow-default/deny-network profile may add the stated subpath-filtered Unix IPC allowance. It must not be described as literal network:none, global Unix access, ANV macOS guard/agent admission or an escape from unsupported Homebrew prerequisites.

Required boundaries:

- ANV_TMP is only the newly created canonical owner-private fixture/tmp directory, never caller/project/global TMP or a host service path. Capture native identity, reject symlink/ancestor redirection and recheck correspondence before wrapped commands. Supply it through a separate sandbox-exec -D argument, not by interpolating path text into SBPL. Keep the literal deny rule and all existing cache/autoremove/source/ownership restrictions.
- Every wrapped command, including every Homebrew invocation and descendant, uses the same profile/parameter. No unwrapped helper/service may act as an IPC-to-network relay. Trusted-host/tool assumptions remain explicit; this is not an arbitrary-tool confinement proof.
- For each literal IPv4 and IPv6 loopback endpoint, require the outside-sandbox HTTP positive, inside startup positive and specific inside EPERM/EACCES77 with no HTTP request. Unsupported IPv6 or a different error is a failed prerequisite, not denial success. A local path allowance must not accidentally satisfy Internet-family rules.
- The inside-TMP positive must actually bind, connect, accept and exchange the fixed payload entirely in the sandboxed program. Use the same program for an outside-TMP path whose unsandboxed positive first proves it usable. Remove only its exact owned control socket before retrying the negative; EADDRINUSE/ENOENT/broken launch cannot count as policy denial.
- Exercise path-component boundaries with a sibling-prefix path and a synthetic symlink/.. escape toward another private fixture directory. Do not assume subpath means string-prefix or that logical paths equal resolved kernel paths. Never target real engine, key, agent or host-control sockets. Cleanup failures retain state and prevent qualification; no global permission or network fallback.
- Report the actual policy, path-role/identity and positive/negative receipts accurately. Successful private IPC plus denied TCP/outside Unix is the new fixture property. It does not retroactively qualify the failed181 runs or imply that every native Homebrew version supports the syntax/route.

Official cached syntax is a useful design reference, not installed-runtime attestation. Final one-file source review and actual AMD64/ARM64 macOS acceptance remain required. No broader backend/VM/WSL2/online/release gate changes follow.
