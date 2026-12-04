# Fresh 935 macOS failures and bounded corrections

## Actual current receipts

Current native run `47307644032`, source head `935940bf2351125bfd38ccf2721e08de37c63cae`, actual merge source `0c1ca6031c14b772ad19de1173de99c6492a03b0`. Both current artifacts were API-size/SHA256 checked before bounded ZIP listing. Only their new small setup/command/pending receipts and the current AMD failure trace were read; neither binary/archive payload nor historical receipt was replayed.

- ARM64 job `144954616039`, artifact `15827132546`, 6471296 bytes, SHA256 `9b3630ea370410466c888e6b44e0cee03fcd7f1970f271c4d80e764fae192b98`: public archive fetch, private UID/GID 40956 with exact kernel list, existing policy/no-sudo controls, actual installation, exact 0555 installed metadata and binary version all advance. Command 35, `bundle install --local`, exits 7 reporting the 11 closure gems unavailable locally. No runtime network fetch or formula-test/removal success is observed.
- AMD64 job `144954615997`, artifact `15827172647`, 1147 bytes, SHA256 `431c0f204a34a0c21b4278bf607fe0c9b252964b820397e585e374bbb0ab7270`: root setup stops after 15 commands, after reading the exact cached Homebrew `5b90e281d4e0c8fbd6ca4d8358276fb305b8d0bd` Gemfile and lock. The current job trace identifies `Unsupported declarative Homebrew Gemfile` in the closed parser. No fetch/account/driver installation stage is claimed for AMD64.

## Exact observed Intel declaration

Intel's pinned Gemfile differs from ARM's `f0d978b35cf8803c7f3ac877e051949767470cd1`. Its byte-exact five-line conditional chooses `ruby "~> 4.0.0"` when `HOMEBREW_USE_RUBY_FROM_PATH` is empty and `ruby ">= 4.0.0"` otherwise. Public source bytes match the current setup receipt's Gemfile SHA256 `4ab8f9eaa60fb7b3f47e65358242ea267ab46e1cdb9754052fe8e0a5443ec8a5` and lock SHA256 `6445139ee31fdf89c1935dfdd9e83a5a70d7deff42b665202aadfe94507d9e53`.

The privileged parser recognizes only this exact anchored whole block as one top-level Ruby-version declaration, without evaluating Ruby or adding a general conditional interpreter. The selector variable must be absent, including refusal when present with an empty value, in the parser/script entrypoint; every driver command's fixed environment excludes it. Unknown/changed/nested/duplicate branches and added gem declarations inside the branch refuse. The current Intel source then yields its own 11-archive checksum-locked closure; it does not adopt the ARM lock or its versions.

## Explicit private Bundler cache mapping

ARM's locked Bundler 4.0.20 source at `ruby/rubygems` tag `v4.0.20` explains the local lookup mismatch. `bundler/lib/bundler/source/rubygems.rb` blob `c69e386d502053b2ce00a0fdd5156e2aa350c6fe` enumerates cached specifications from `Bundler.app_cache`; `settings.rb` blob `d49cb9a06d2c853c3b6e27ac508bac690b784992` defaults that to `vendor/cache`. Previously the verified archives were copied into the private standard GEM_HOME/cache, without explicitly selecting it as Bundler's application cache. Homebrew's tracked `.bundle/config` supplies its private vendor/bundle path, but the fixed local preparation intentionally ignores config files.

The driver now explicitly sets BUNDLE_PATH to the owned copied prefix's vendor/bundle and BUNDLE_CACHE_PATH to its verified private GEM_HOME/cache, with shared gems disabled. IGNORE_CONFIG, frozen lock and `install --local` remain. Before local installation, trusted portable Ruby runs a source-free Bundler metadata probe under the unchanged outer SBPL. The actual bundle path, archive cache, version and cache filenames are retained in pending evidence, then required to match the exact private paths and verified archive names. Original/system/relative/cache-alias namespaces, missing/duplicate archive names, unknown metadata or unsupported version refuse; there is no fallback. These actual mapping values have not yet been observed natively.

Root-only fetch remains opaque public data with existing bounds and archive identities/checksums. New gem metadata/hooks run only after the established private UID/kernel-group/no-sudo and unchanged sandbox checks. No original Homebrew/cache mutation, runtime network exception, skipped formula test or forced cleanup is introduced.

## Verification and remaining native work

Three new focused control groups passed in 0.242 seconds: exact known conditional versus unknown/nested/changed/duplicate branches and selectors; private Bundler path/cache namespace refusal; and selector-variable entrypoint refusal before paths/platform/network. Capture: `anv195-mac-new-controls.log`. Python compilation and scoped diff checks passed. Unchanged control groups were not replayed.

Frozen source manifest `anv195-mac-bundler-path-hashes.json`: helper `8a35f95ce3c42d3bc17acc87c366e4be15e8332f1e13e1fa319247e7320d2b3d`, driver `e4453c8b50e8db4e862aaecc982118ed192ae9e2fd8469ef239469230380c056`, tests `176e9da0615e7994149d2d6e33ac12cc1fec8388b9b585f810c5d8dac273cd5a`. Independent source review found no blocker, matched all three frozen hashes and passed the three new copied controls in 0.264 seconds. Review `anv195-mac-bundler-path-security-review.md`, SHA256 `fc43b1d4cd71387f9b2516daec8b7997c90454c086360a3364db849da08b54ad`; adjacent review hashes SHA256 `1b9dcddbd5384dad6cb64496f023472f4fbf2d008eb1765a194fbd45b44d0760`. It replayed no artifacts, Ruby/native execution or downloads and made no native installation claim. No macOS operation or actual gem download/install was performed locally.

Both native architectures still need actual local Bundler install/check, formula test, owned removal and unchanged original-state checks. These are remaining implementation/acceptance tasks on available runners, not an external hardware or account blocker. Separate Darwin terminal files remain unchanged at their independently reviewed freeze; their native PTY execution is still pending and was not included in source 935's core results.
