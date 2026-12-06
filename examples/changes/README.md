# Reviewed changes from an edited copy

The new manual owner commands compare a separate quiescent edited copy with a
verified snapshot. They create a review patch, never apply it to your original.
This is separate from sandbox create/delete support, which is still disabled
until independent Docker path-status observations are qualified.

For a synthetic complete create/edit/delete demonstration, build a native ANV
binary and run:

```sh
bash scripts/build-release.sh /ABS/NEW_CANDIDATE_DIRECTORY
bash scripts/demo-changes.sh /ABS/NEW_CANDIDATE_DIRECTORY/anv-linux-amd64
```

The build requires a clean checkout and a new output directory. The filename
above is the Linux AMD64 example; select your actual native platform's candidate
filename. No cross-build stands in for another native platform.

The developer fixture requires a Unix shell, Python3 and Git. It stages only
synthetic public text, creates a digest-bound plan, renders a patch including
nested/empty files, and validates/applies it only to a separate synthetic Git
copy. Original bytes remain unchanged. Its temporary artifacts remain for review.
The native CI driver also tests the real migrated/signed-project form using each
compiled native candidate; actual CI results must be recorded before claiming
another OS/architecture passes.

For migrated projects, use `project-change-plan` and `project-export-changes`
with the separately supplied owner public key. Neither accepts an unlock key.
See the [user guide](../../docs/USER_GUIDE.md#reviewed-createeditdelete-from-an-edited-copy).

Permissions describe optional creation and allowed deletion; they do not force
either operation. Empty present files are distinct from absent files. Creation
is relative to the selected snapshot, not proof of absence in the original
repository. Git headers use the explicitly reviewed `text-100644` convention;
they do not observe or enforce original executable modes. Binary, metadata,
hidden/reserved and unreviewed paths remain unsupported.
