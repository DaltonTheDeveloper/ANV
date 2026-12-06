# Phase194 public Homebrew test-gem bootstrap: bounded security review

Verdict: no confirmed unresolved blocker in the final three frozen sources. One medium entrypoint validation finding was reproduced and fixed. This is an administrator packaging-fixture dependency preparation change, not product runtime/agent/backend admission.

## Fixed finding

The first new `--fetch-public-gems` branch used `assert __debug__`, unlike the ordinary explicit optimized-mode refusal. With Python-O, that guard and manifest/name/path/hash/size assertions disappeared. An independent unprivileged, network-stubbed subprocess control supplied only synthetic public bytes and an invalid relative gem name: the original helper returned0 and created a new file one level outside its own intended temporary archive directory. No root, network or real data was involved, and no observed native exploitation is claimed; the actual fixed-env CI child is not invoked with-O.

The final explicit `if not __debug__: raise RuntimeError('Optimized validation refused')` precedes branch/argument/path/network processing. The identical control now returns1, specifically reports optimized refusal and creates no escaped file. A new author subprocess regression also requires that refusal with no args/fetch no args/fetch bad paths. Exact initial/final sources and replay control are preserved at `/workspace/scratch/anv-security-mac-gems-8nnhsp09`.

## Final design/code assessment

Root setup reads the copied Gemfile/lock and compares exact tracked bytes to the pinned trusted cached Homebrew commit. The root parser does not evaluate Ruby/Gemfile/gemspec code. It selects a bounded default+formula_test closure from a single RubyGems source, requiring unambiguous selected versions/checksums and supported numeric dependency constraints; unsupported selected native/prerelease ambiguity refuses. This is not a full Bundler lockfile implementation. Final local Bundler checks/test remain necessary.

The child fetcher obtains opaque bytes only from fixed rubygems HTTPS download paths, using safe names/versions, certificate validation, no redirects/encoding/proxy/auth, exclusive no-follow files, per-file16MiB/total64MiB and checksum checks. It performs no archive unpack/evaluation/install. Files become root-owned read-only, with root-readonly context binding source hashes, native file identities and archive digests. The dropped-user driver resamples them and the copied Gemfile/lock before local cache use/commands. The bound source remains the trusted cached tool deployment assumption, not a newly claimed signature/publisher attestation.

The actual timing bounds are15s socket operations,120s deadline checks between operations/reads and a180s parent child-process timeout. Synchronous HTTP reads are not guaranteed interrupted at exactly120s; the parent hard bound remains. No hidden credential/environment inheritance is added: the subprocess gets the existing closed root environment and http.client makes direct fixed-host requests.

Only after the fresh non-admin identity/kernel-group, unchanged Seatbelt network/private-IPC/no-sudo/Ruby controls and actual package install/version does the driver run local bundle install/check. Gem specs/extensions may execute then, as the dropped fixture account under the unchanged policy, never as root. GEM_HOME/PATH and frozen/ignored-config/no-retry Bundler settings are fixed temporarily and restored in finally. No original cache mutation, new network permission, test waiver or forced cleanup is added. The subsequent real brew test/uninstall remains mandatory. This trusted packaging fixture is not an agent filesystem-isolation or VM proof.

## Executed verification and limits

Six new copied-source parser/fetch/optimized-entry groups passed (1.236s). They exercise finite closure/constraints, unknown DSL/source/platform/checksum refusal, opaque fixed-HTTPS fetch, size/redirect/checksum/deadline/collision refusals and exact optimized-mode rejection; all network calls are mocks. The independent before/fixed control described above also passed its contrast. No unchanged older suite or artifact replay was run.

No actual network/download, root, macOS, Homebrew/Ruby/gem code, real credentials, provider or original cache operation was performed. Actual locked native inputs, public download availability, dropped-user local dependency preparation, brew test and owned removal remain next-run evidence, not declared repaired. Full-product gates remain pending. Shared repository source was not edited.
