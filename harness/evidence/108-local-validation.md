# Scoped publication matrix checks before native execution

Baseline HEAD543d7dde306bcfec3b0288425e6bd73510908338; uncommitted test/harness
increment, exact implementation hashes are recorded in the independent reviews.
Production Go files are byte-identical to b60adf64f445e7c31ddbd585bbd05c8467049d8a.
No daemon/native matrix fixture was run locally. Rootless Docker lacks the
required freezer here; no fallback or bound change was attempted.

- `make verify GO=/workspace/scratch/toolchain/go/bin/go`: exit0; Go1.27.4;
  guard race33.273s, other package tests, vet and CLI build pass. The completion
  validator reports80/80 full requirements unfinished, as expected.
- `python3 -m unittest discover -s harness -p 'test_*.py'`: exit0,17groups pass.
- Old096/100 synthetic validator regression scripts: exit0; existing9/30
  refusal controls are retained. These are parser controls, not native proof.
- New publication parser:16 synthetic case shapes and416common refusal controls,
  30receipt controls,18stream controls,40rehash/relink canonical/native controls,
  exact-PASS/checkpoint/optimized-Python controls pass in7groups. These validate
  evidence handling only; synthetic positives cannot qualify any backend.
- `git diff --check`: exit0 before evidence preservation; final check required.

Early plan107 and implementation108 reviews are bounded automated independent
reviews. The initial image-command mismatch and five evidence-parser shapes
are preserved with fixes/retests, not omitted. Missing/ambiguous originalexec
receipts, partial writes/IO or invalid journals cannot authorize fixture teardown.
The next required step is source-matched actual LinuxAMD64/ARM64 execution for
both modes at all8events, plus unchanged baseline/six-native/Docker/source checks.
Fullfault/crash/lostreply/barrier/recovery/Work and all80 product gates remain
pending; no merge or publication is authorized.
