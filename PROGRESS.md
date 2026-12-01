# ANV current progress

**Offline coding/edit/test/patch workflow implemented and accepted on real hosted
Linux. READY_EXPERIMENTAL for documented synthetic evaluation only.**

- `anv work` uses reviewed selected text, streamed tool input/output, private
  bounded memory and frozen validated patch capture. Host originals stay intact.
- Real Go test fails before editing and passes after editing. Patches apply;
  unsafe output and cancellation leave no patch. A real shell/Go demo passes.
- Existing guard, signed trusted execution, replay/expiry and signal regressions
  pass. The secret-bearing profile still has no writable source or mounts.
- Application/artifact source: `44f6f90d4fcf62ec2cc899444c432011e1394550`.
  Hosted run 46721407961 passes Linux/macOS core/scans and real Linux isolation.
- Two local four-target builds match each other and downloaded CI binaries.
  ZIP/internal checksums, all binary scans and native Linux candidate smoke pass.
- Evidence 016–017 and docs/control/FINAL_REPORT.md record current results.
  Independent review 013–014 is complete for its earlier baseline, not the new code.

Local rootless Docker lacks freezing; it refuses before source intake. The first
hosted tmpfs archive export failed and was fixed using a validated Docker-managed
memory volume. Both failures and their resolution are recorded in evidence 015–016.

The broader host-agent goal remains incomplete. Online named agents, macOS guard,
general file operations, pseudo-TTY interaction and recovery remain unsupported.
The demo uses offline programs, not a live language model. Read HANDOFF.md for
continuation and historical access/tool/policy-notice context.

Existing verification branch and draft PR #2 remain. No merge, release, tag,
package or external announcement is authorized or performed.
