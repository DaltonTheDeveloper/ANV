# Reviewed staging and patch export

The migration-aware path is `project-stage`/`project-work`, specified in
[MIGRATION](MIGRATION.md). It authenticates a private exclusion policy and uses
the distinct V2 signed projection manifest. `project-work` refuses legacy V1
snapshots. The commands below preserve their legacy explicit-selection contract
and do not enforce migrated-original exclusions.

`anv stage SOURCE NEW_SNAPSHOT FILE [FILE...]` copies only the explicit selection
and prints the SHA256 digest of ANV-MANIFEST.json. Review both the selected file
contents and manifest, and retain that digest outside the agent workspace.
There is no recursive repository import and no automatic secret discovery.
Never select real credentials. Explicit selection is the owner review boundary;
ANV cannot determine whether ordinary source text contains credentials.

Paths are relative ASCII components beginning with a letter, digit or underscore;
remaining characters may also include dot or hyphen. Hidden paths (except canonical root .anv), whitespace,
absolute paths, traversal, symlinks, hardlinks and special files are refused.
ANV-MANIFEST.json is reserved. Only UTF-8 text with LF endings (including a final
LF when nonempty) is supported. Per-file limit: 1 MiB; total: 16 MiB; 128 files.
Review controlled parent directories; a hostile same-UID host is outside scope.

Snapshots contain SHA256 content digests and are written read-only (0400 files,
0500 directories). These permissions are not an immutable-filesystem security
claim: retained digest verification detects edits even if permissions are reset.
An interrupted snapshot may remain; ANV never recursively deletes user paths.

Create a separate editable copy containing only the selected files, without the
manifest. `anv export SNAPSHOT EDITED EXPECTED_DIGEST NEW_PATCH` verifies the
manifest and every baseline file, then exclusively writes a unified text patch
(0600). Only edits to selected existing paths are supported. Added/deleted files,
extra directories, metadata, links, binary/unterminated text and altered baselines
fail closed. Empty text files are supported. Export does not apply the patch.
Review it and apply manually to the intended repository revision.

This workflow never mounts the repository or snapshot into a container. Current
guard runs only reviewed code baked into images. Building an image from selected
files remains an explicit owner action; review its resulting immutable image ID.
Go 1.26+ is required for descriptor-relative os.Root filesystem operations.

The root .anv may be selected only when it contains exact sorted inert references
from import. Literal values, comments and malformed references are refused in
both snapshot creation and patch export. Other hidden paths remain unsupported.
