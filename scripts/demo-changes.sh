#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
 echo 'Usage: scripts/demo-changes.sh PATH_TO_NATIVE_ANV' >&2;exit 1
fi
changes_demo=$(mktemp -d)
mkdir -m 700 "$changes_demo/source" "$changes_demo/edited"
printf 'before\n' > "$changes_demo/source/main.txt"
: > "$changes_demo/source/empty-delete.txt"
snapshot_digest=$("$1" stage "$changes_demo/source" "$changes_demo/snapshot" main.txt empty-delete.txt)
plan_digest=$("$1" change-plan "$changes_demo/snapshot" "$snapshot_digest" "$changes_demo/plan.json" nested/new.txt,empty-new.txt empty-delete.txt)
mkdir -m 700 "$changes_demo/edited/nested"
printf 'after\n' > "$changes_demo/edited/main.txt"
printf 'created\n' > "$changes_demo/edited/nested/new.txt"
: > "$changes_demo/edited/empty-new.txt"
"$1" export-changes "$changes_demo/snapshot" "$changes_demo/edited" "$snapshot_digest" "$changes_demo/plan.json" "$plan_digest" "$changes_demo/review.patch"
python3 - "$changes_demo" <<'CHECK_COPY'
from pathlib import Path
import os,shutil,subprocess,sys
if not __debug__:raise SystemExit('Optimized Python cannot verify the manual-change demo')
root=Path(sys.argv[1]);applied=root/'applied';hooks=root/'empty-hooks'
applied.mkdir(mode=0o700);hooks.mkdir(mode=0o700)
for name in ['main.txt','empty-delete.txt']:shutil.copyfile(root/'source'/name,applied/name)
env={k:v for k,v in os.environ.items() if not k.upper().startswith('GIT_')}
env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
git=['git','-c','core.hooksPath='+str(hooks),'-C',str(applied)]
for args in [['init','--template=','-q'],['apply','--check',str(root/'review.patch')],['apply',str(root/'review.patch')]]:
 subprocess.run(git+args,check=True,env=env)
assert set(p.name for p in applied.iterdir())=={'.git','main.txt','nested','empty-new.txt'}
assert (applied/'main.txt').read_bytes()==b'after\n'
assert (applied/'nested/new.txt').read_bytes()==b'created\n'
assert (applied/'empty-new.txt').read_bytes()==b''
assert (root/'source/main.txt').read_bytes()==b'before\n'
assert (root/'source/empty-delete.txt').read_bytes()==b''
assert not (root/'source/empty-new.txt').exists() and not (root/'source/nested').exists()
print('manual-reviewed-create-edit-empty-delete-original-retention=true')
CHECK_COPY
echo "Synthetic originals unchanged. Review $changes_demo/plan.json and $changes_demo/review.patch."
