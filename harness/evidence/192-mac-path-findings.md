# Phase 192: current private-group fixture evidence path

## Fresh ARM64 observation

Current native run `47293655904`, ARM64 job `144907850549`, source `b4d9297e521e2ce047d03933080fc6ce5aba7e66` / actual merge source `7d70067a1b3e93f92ba487873078af36a1f48ebe`. Only its small artifact `15820838440` was inspected: 2085 bytes, API SHA256 `6cce97158d9b35e7341ef9952a863ec461a1487a9db64f84752da501003d2af3` verified before reading its two bounded regular members.

Root setup successfully created the fresh private group and account `anvbrewb4d16c60edb9`, UID/GID `40818`, with the exact GeneratedUID `00D08B06-4C7F-41C0-8E7B-EC9E72AC0A3F` and sole fresh-user membership. The observed directory list was `[12, 61, 100, 701, 40818]`; every name/GID mapping matched, and `staff` was absent. The exact root no-sudo listing passed. The new private-group setup therefore advanced past its metadata/directory checks.

The fresh job log then shows the staged dropped-account driver reaching `harness/homebrew_package.py:97`, where inspecting the precreated output directory raises:

```
PermissionError: [Errno 13] Permission denied: '/Users/runner/work/_temp/anv-homebrew-evidence'
```

The code has already loaded the root-owned context and checked actual UID/GID and exact legacy kernel groups before this line, but no literal per-command identity receipt, Ruby check or driver `pending.json` was written yet. There are no package install/test/remove or native network-control receipts from this attempt. Do not count those later stages as passed.

The private user cannot traverse at least one runner-owned ancestor of the requested output path; changing the leaf owner does not provide ancestor traversal. The trace does not identify which ancestor's exact mode/ACL caused the denial. It is not another Homebrew group refusal.

## Narrow proposed correction

The parent owns `.github/workflows/native.yml`. Change only the Homebrew invocation's evidence output and its matching upload-artifact input from runner.temp to the same bounded path under native `/private/tmp`:

```
/private/tmp/anv-homebrew-evidence-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.artifact }}
```

The existing root fixture still requires a nonexistent path, creates the leaf mode0755 and transfers only that leaf's ownership to the fresh UID/private GID. Run, attempt and target identify this one native fixture; collisions refuse rather than delete or adopt. No existing runner/home ancestor permissions, memberships, Homebrew safety logic, root-owned source/context, legacy kernel checks, no-sudo assertions or outer SBPL policy need to change. No symlink or privileged supervisor fallback is introduced. Our three Mac source files remain unchanged.

No repeated historical artifact validation or local native/root command was performed. Native install/test/remove verification remains pending on both architectures; AMD64's current job was still in progress when these ARM64 facts were reported. This is a synthetic fixed-formula fixture and needs no external provider account or project credential.
