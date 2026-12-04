# Independent review: phase 194 common/Linux owner terminal and ANSI

Verdict: no scoped blocker remains in the six frozen files. This review is independent of the frontend implementation I authored. Core protocol, Windows production adapter and macOS native adapter are separate review scopes; the interactive wrapper and Windows ConPTY test fixture receive separate reports.

## Parser and lifecycle boundary

The filter holds incomplete UTF-8 and escape prefixes across calls, admits only a closed bounded CSI/escape subset, rejects malformed UTF-8, raw and encoded C1/control characters, terminal queries, OSC/clipboard, DCS/tmux, APC/PM/SOS, unknown/private modes and unfinished sequences. No partial escape prefix is displayed; refusal is sticky. Earlier displayed text cannot be recalled. Cursor, bracketed-paste and synchronized-update modes have a fixed final baseline; alternate-screen/mouse/query modes remain refused.

A concrete inherited-encoding edge raised by the author was corrected during review: a printable UTF-8 character may contain byte 0x9b/0x9d, which a legacy 8-bit decoder could interpret as CSI/OSC. The final common entry performs bounded trusted POSIX ESC%G UTF-8 enrollment after native raw entry and before any guest Write, then reenrolls in its fixed Finish baseline. Failure is sticky and still attempts native restoration/closure. Windows wide-console output skips byte-decoder enrollment. Supported POSIX emulators must honor UTF-8 selection; native APIs do not attest arbitrary legacy emulators or restore their prior encoding. This is not universal emulator safety or a prior-emulator-state snapshot.

Common session ownership is exclusive, cancellation propagates to active I/O, writes/filter state serialize, and Finish is sticky/idempotent. It attempts native finish even after parser/reset/enrollment refusal. Native checked restoration is separate from the fixed display baseline. Failure retains the process's session lease rather than silently allowing terminal reuse.

## Linux native custody

The adapter requires actual matching standard input/output terminal endpoints and the exact current foreground process group/session. It refuses redirected endpoints, missing standard slots, unsupported geometry and drift. A fresh nonblocking CLOEXEC /dev/tty open description avoids changing inherited standard-I/O status flags. Reads/writes use finite polls with context/closure checks; the far-deadline overflow was fixed before the final Linux freeze. Active operations join before owned FD closure, preventing close/reuse races.

Raw termios is set and checked; restoration uses the owned terminal reference and exact original attributes. Borrowed-handle drift still attempts safe owned restoration, while retaining refusal. Loss of owned foreground/session custody refuses restoration authority; there is no alternate-TTY, host-stdio replacement, automatic privilege fallback or unknown-state cleanup grant.

## Checks actually executed

Seven selected new frozen test groups passed under -race in 9.579 seconds: stream split/unsafe/EOF/bound controls, common reset/native-close controls and actual local unprivileged fresh Linux PTY subprocess controls for I/O, geometry/resize, blocked read/output cancellation, exact termios/status-flag restoration and owned-FD retirement. Six negative native modes covered redirected, zero/oversized geometry, background, closed stderr and borrowed-handle restoration drift. These are Linux terminal-adapter controls, not Docker/SSH/model/end-to-end product acceptance.

After the common-only encoding correction, only its changed enrollment-order/failure-close control was run: -race PASS 1.039 seconds. Two independent controls in an isolated exact-source copy passed -race in 1.017 seconds: all 32 raw/UTF-8 C1 values at every byte split, and active-read-entry barrier plus Finish cancellation/native-close ordering for both safe and refused output. Their source is in `/workspace/scratch/anv194-terminal-independent-review-pn1wwuha/review-controls/internal/ownerterminal/review_controls_test.go`. No repository source was modified by review.

All six final hashes matched before/after review. No historical artifact, privileged command, provider/account access, actual Codex process, application execution, Windows/macOS native operation or aggregate release gate was replayed or claimed. Native online interactive acceptance and unsupported compatibility profiles remain work/prerequisites, not a completed product.
