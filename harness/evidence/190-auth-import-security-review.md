# Phase190 auth-import: bounded independent security review

Verdict: no confirmed unresolved security blocker in the reviewed final source. This is a source/isolated Linux correctness review, not Windows/macOS runtime qualification or provider-account validation.

## Scope and custody

Reviewed the frozen command/reader/publication implementation, dispatch/help, and tests: initial ten files, then the final eleven-file manifest including the Windows-only follow-up. All final hashes were independently matched and copied to `anv190-auth-import-security-review.hashes.json`. Shared production files were not edited. Snapshot, replayable independent controls and command results: `/workspace/scratch/anv-security-auth-import-d_0c9hy3`.

The exact grammar requires owner assertion of a separate limited Codex account. Only a native dedicated single-consumer pipe is accepted. EOF, the 16KiB bound, shared key syntax and checked input close/flag restoration precede exclusive private output creation. Optional one LF/CRLF is explicit. The output is a digest; failures do not overwrite or remove existing originals. Partial or completed private publications may remain after an error, including digest-output failure; no success is reported. Parent/file identities, owner privacy and single-link conditions are checked through the final publication/readback. No provider call, environment discovery or vault loading is introduced.

## Finding and follow-up

Initial Windows input scope was broader than the intended local byte-pipe profile: `FILE_TYPE_PIPE` admitted named pipes without establishing locality/type. The sole-consumer premise prevents another reader draining bytes between Peek and Read, but does not establish local transport. I did not reproduce a native Windows stall or secret exposure; this was a source-level input-scope/qualification gap.

The author added a fail-closed query of the held duplicate's native `FileIsRemoteDeviceInformation`, requiring an exact one-byte local result, then exact byte-type/byte-read pipe modes. Unsupported or remote/message/unknown modes refuse before Peek; no PID/name fallback or pipe-mode change was added. Final Windows source SHA256: `84f2024960464d001d8d7d8dcf0e83b084962139bc8e6244f05ad26aea9a5056`; new native Windows tests: `550b8a2c6de626a895abe8a20a98876532173243c9321ef2e393f34e82d5d0fe`. This correction was reviewed statically, not executed on Windows.

## Executed verification

In a separate copied repository, with cached Go and network module lookup disabled:

- `go test -race ./cmd/anv -run '^TestAgentAuthImport' -count=1`: PASS 1.279s. Real synthetic Linux pipes/PTY, EOF and cancellation, bounds/format/grammar, private geometry, retained originals, owned-handle reuse and sticky close errors.
- Two additional isolated controls, `go test -race ./cmd/anv -run '^TestSecurityAuthImport' -count=1`: PASS 1.023s. Independently verified CLOEXEC and independent nonblocking Linux OFD with unchanged borrowed blocking flags, and cancellation during digest output refusing success while retaining the exact private file and emitting only its digest.

The final Windows-only edit did not change these tested Linux/common bytes. The author reports Windows/macOS cross-compilation; I did not count compilation as runtime evidence.

## Remaining limits

Actual Windows anonymous-pipe success, EOF/cancellation, native message-pipe refusal and private DACL publication must pass native CI; unsupported locality queries must remain refusals. Actual macOS pipe behavior and restoration must also pass native CI. Darwin intentionally changes a dedicated shared OFD temporarily and restores it through its owned duplicate before publication; abrupt termination cannot guarantee restoration, as stated in help. Sole-consumer/dedicated-pipe and trusted owner-host prerequisites remain explicit. Key syntax and the assertion flag do not establish account provenance or limited privileges. No real credentials, daemon, network, provider, native macOS/Windows, installation or broad historical replay was used in this review. Full-product gates remain unchanged.
