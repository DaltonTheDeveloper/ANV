# Early security design review: fresh streamed tool hashing

Baseline `da935b563933bd0bf6ff4c3704500cb35054893f`. Read-only design review before product implementation. Inspected serviceToolFingerprint, provisioning and validate call sites, actual API-current use and securefs trust/open/identity predicates. No implementation, shared edits, delegation, tests, daemon, network, privilege, commit or push. This is not final code or native parity qualification.

No design blocker was found for a distinct fresh bounded streaming revalidation path, provided every existing trust predicate/caller and the exact cap+1/error semantics below remain. validate currently discards returned tool bytes, whereas provisioning needs the seccomp bytes. Removing the unnecessary byte materialization can preserve the fingerprint result while leaving all fresh hashing and sampling intact. It cannot be replaced by mtime/size/identity-only acceptance or a cached digest.

## Baseline behavior to preserve

serviceToolFingerprint checks serviceTrustedParents, opens through securefs.OpenFile, fstats the pinned file, requires TrustedExecutable (regular root-owned non-group/other-writable), optionally requires at least one executable bit, rejects stat size greater than128MiB, captures native Identity, then reads until EOF through a128MiB+1 limit. It rejects any read error or actual length above128MiB and returns original Path, lowercase standard SHA256 and the captured Identity. securefs's open additionally supplies no-follow/nonblocking final access and single-link regular-file checks. Identity is captured from the same open descriptor, not a later path lookup.

Provisioning calls that full-byte path for fixed tools and obtains seccomp bytes; seccomp additionally needs <=2MiB and valid JSON. validate iterates the four fixed allowed tool paths, calls fingerprint freshly, compares the entire serviceTool value, then continues all private seccomp/configuration/role checks. API current and every authenticated dial/request repeatedly invoke that validation. None of those call sites/checks, allowed paths, ordering, sizes, tool/native identities or comparison fields may disappear in this optimization. Non-Linux service parents and Windows TrustedExecutable remain refusal; portable SHA tests do not enable those services.

## Minimum implementation contract and hazards

1. Share exactly the trusted-open/stat/executable-mode/size/Identity predicates between byte-retaining and streamed paths. A shared helper must close the descriptor on every setup failure, return a held descriptor on success and make closure ownership explicit. Preserve the original full-byte provisioning path and private seccomp/config checks; only the validation caller that discards bytes changes to the companion hash result. Do not duplicate trust rules in two near-matching branches.
2. Every invocation must open and read freshly from offset0 on the pinned descriptor, using a new standard SHA256 state and a fixed small private buffer. Stream through a LimitedReader with bound128MiB+1, not only128MiB or the previously statted size. Check both returned error and byte count before returning success. The original Path and pre-read Identity remain part of the compared result; the returned SHA must match serviceDigest of all bytes actually consumed at a successful EOF.
3. Do not hash only fi.Size bytes, a SectionReader bounded to stat size, or a successful CopyN(limit) prefix. A file can grow after stat; those shortcuts can miss trailing bytes or over-limit data. Initial size>cap still refuses before reading, and actual cap+1 refuses even if initial metadata was smaller. Hashing the extra refusal byte internally is harmless because no digest/result succeeds for over-cap input.
4. io.CopyBuffer may ignore its supplied buffer if the source/destination provides WriterTo/ReaderFrom. Wrapping the file in the bounded LimitedReader and writing to the standard hash prevents an unbounded file fast path; otherwise verify that the fixed-buffer promise really holds. Do not bypass the limiter for a purported optimization. Full read through EOF within the limit is required; short successful reads are not truncation errors by themselves.
5. Preserve (n>0, non-EOF error) refusal even if those bytes happen to produce the expected digest, and normalize terminal EOF as io.ReadAll does. Empty data currently succeeds if file trust/mode permits it; zero-length files, short reads and finite zero-progress reads must not acquire accidental new rejection or early-success behavior. A new comparison requiring n==initialSize would be a separate strengthening under file churn, not exact old semantics. No hard-coded one-read assumption or generic returned-error suppression.
6. Same held descriptor does not provide an atomic immutable content snapshot. Trusted-root in-place mutation, replacement races and hybrid reads already have sequential-read limits; streaming does not create tamper-proof or rollback guarantees. Do not add stat/hash caches, hashing fewer tools, skipped callers, parallelism, less frequent reads or larger deadlines. If close/post-stat errors are newly treated differently, record that as a deliberate behavior change rather than silently calling it exact parity; the baseline defers Close and ignores its error.
7. Failure must return no usable fingerprint, retain the same refusal/error boundary and close owned handles. No raw tool bytes, JSON, auth or content-dependent debug output is needed. Buffer/hash reuse or pooling is not required and would add ownership/concurrency concerns; fresh per-call state is the simplest supported design.

## Required differential and native controls

- Standard digest parity: empty, one-byte, binary/NUL/high-byte, odd lengths and buffers at B-1/B/B+1, multiple buffers and known SHA vectors. Compare the complete serviceTool Path/SHA/Identity for stable actual trusted fixtures against the preserved baseline/full-byte path, not just two implementations of a new helper. Returned provisioning/seccomp bytes must remain exact.
- Bounded reader parity: cap-1/cap/cap+1; initial over-cap stat; growth after small stat; truncation; final partial read with EOF; partial data with non-EOF error; error at first read and exactly at cap; repeated short/finite zero-progress reads. The cap+1 case must refuse rather than return a hash of the accepted prefix. Small injected limits can exercise helper logic, but separately verify the production128MiB+1 wiring/boundary.
- Freshness: repeat validation after same-size/same-inode content mutation and require a changed digest/refusal against the pin. Reopen after byte-identical native-identity replacement and require mismatch of the complete fingerprint. No timestamp-only shortcut may pass. Concurrent independent calls must not share hash state/buffer offsets or leak a descriptor on error.
- Trust parity with own synthetic fixtures: symlink/final hardlink, nonregular/FIFO, owner mismatch, writable file/ancestor, symlinked/untrusted ancestor, exec bit absent when executable=true versus allowed when false, stat/open/Identity/read failure, and exact-size refusal. Do not mutate installed system tools or read real credentials. A rootful hosted fixture must use its own explicitly created protected namespace; ordinary non-root test directories cannot stand in for TrustedExecutable positive proof.
- Native core jobs may execute portable digest/error controls on all six targets, keeping actual backend support separate. Actual rootful Linux amd64+arm64 must verify old/new complete fingerprints for the four pinned public tools, valid native service setup/readiness, changed own-tool/config rejection, original native publication success/two scoped faults and all baseline request/native checks. Preserve byte-retaining seccomp import/config equality and source-matched candidate assembly.
- Under unchanged180-second fixture/210-second process caps, record actual corrected-source basic/fault durations and exact traces. Re-profile if evaluating the optimization. No local microbenchmark or Linux-only hash parity can qualify VM/WSL2/online/full-product or promise the end-to-end timeout is fixed.

## Timing evidence inspected separately

The archived CPU summaries at da935b5 were read (hashes in the manifest). The x86_64 summary reports180.05s duration/219.30CPU samples, serviceToolFingerprint175.65s cumulative80.10%, SHA block92.04s flat41.97%, memclr43.50s flat19.84%, memmove14.29s flat6.52%. ARM64 reports117.77s duration/146.47CPU samples and fingerprint75.94% cumulative. These support investigating allocation/copy overhead alongside mandatory fresh SHA work. Cumulative stacks overlap; percentages cannot be summed/subtracted as predicted wall-time savings. Parent independently verified artifact/source/profile provenance; this review did not download/replay or re-attest those runs. The remaining SHA work remains mandatory, and native results must establish any improvement.

## Exact baseline hashes

| File | SHA-256 |
| --- | --- |
| `AGENTS.md` | `779b67eaaa61766c1e10fa96dedb441ce557df6b45ab1165cbee284b2c8c8795` |
| `internal/guard/podman_service.go` | `25a460cb7c344108adc61e85df4525d06a59f3dec8df6c6ef31c5918ed0c756b` |
| `internal/guard/podman_service_linux.go` | `839f8edfd211f4ade0c016331fbe9253dc6db7792b34589a6ba21168e7faa023` |
| `internal/guard/podman_service_other.go` | `724849b99af7754b4f2909d580e5cb22144308bd752d54960ca955fa1a9cf80b` |
| `internal/guard/podman_api.go` | `acf711e379f6f37fb74d381398180a524625cc8f109cebb2ed42a2581eb03e8b` |
| `internal/securefs/fs.go` | `bfd3985c0e337e430d10b9e70de5409a60b10b7c2825853028078141e445dac3` |
| `internal/securefs/fs_unix.go` | `d9a6f3db12b6502136a90571d7f3dbb3223a20bdf46ee1fac3ed5e2a703841f3` |
| `internal/securefs/fs_windows.go` | `5ed142877f0d4966fa44520610b957c6dd35d5684c0cfae760ac41d8fd91c337` |
| `internal/securefs/identity_unix.go` | `0f6f0af74781c79d2f18e64aadc19f0ee014ecd14f535b2f9f7ade540a29fdef` |
| `internal/securefs/identity_windows.go` | `855ec5d23e76a75b568363c7045caa126c44aca4621135c48021df1ce0e093fc` |
| `docs/design/PODMAN_SERVICE.md` | `27bc0fe833a03570daa16bd22da02d6b9faa04c9116602f0deb8617c940c1322` |

Source and archived-summary manifest: `/workspace/scratch/anv-security-tool-streaming-design-review-da935b5.hashes.json`. All full release gates remain unchanged.
