#!/usr/bin/env bash
set -euo pipefail
test -z "$(git status --porcelain)" # Refuse unstamped working-tree binaries.
GO=${GO:-go}
fixture_tmp=$(mktemp -d)
fixture_output=${ANV_REVIEWED_EVIDENCE_DIR:?set a fresh evidence directory}
mkdir -m 700 "$fixture_output" "$fixture_tmp/context" "$fixture_tmp/config"
docker_reviewed() { env -i PATH=/usr/local/bin:/usr/bin:/bin docker --config "$fixture_tmp/config" --host=unix:///var/run/docker.sock "$@"; }
cleanup_reviewed() { rm -rf -- "$fixture_tmp"; }
trap cleanup_reviewed EXIT
test "$("$GO" env GOHOSTOS)" = linux
fixture_arch=$("$GO" env GOHOSTARCH)
case "$fixture_arch" in amd64|arm64) ;; *) exit 2 ;; esac
CGO_ENABLED=0 GOOS=linux GOARCH="$fixture_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$fixture_tmp/anv" ./cmd/anv
CGO_ENABLED=0 GOOS=linux GOARCH="$fixture_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" build -trimpath -buildvcs=false -o "$fixture_tmp/context/probe" ./harness/probe
CGO_ENABLED=0 GOOS=linux GOARCH="$fixture_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" test -c -trimpath -buildvcs=false -o "$fixture_tmp/guard.test" ./internal/guard
if [ "${ANV_REMOTE_ONLY:-}" = 1 ]; then
  CGO_ENABLED=0 GOOS=linux GOARCH="$fixture_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" build -trimpath -buildvcs=false -o "$fixture_tmp/remote-peer" ./harness/remotefixture
fi
cp -a "$("$GO" env GOROOT)" "$fixture_tmp/context/go"
python3 - "$fixture_tmp/context/runtime" <<'PY'
import pathlib,shutil,subprocess,sys
root=pathlib.Path(sys.argv[1])
for tool in ['/bin/tar','/bin/sleep','/bin/sh','/bin/sed']:
    paths={tool};p=subprocess.run(['ldd',tool],capture_output=True,text=True)
    if p.returncode and 'not a dynamic executable' not in p.stdout+p.stderr:raise RuntimeError('public runtime dependency lookup failed')
    paths.update(x for x in p.stdout.split() if x.startswith('/') and pathlib.Path(x).is_file())
    for item in paths:
        target=root/item.lstrip('/');target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(item,target,follow_symlinks=True)
root.chmod(0o755)
for path in root.rglob('*'):
    if path.is_dir():path.chmod(0o755)
PY
cat > "$fixture_tmp/context/Dockerfile" <<'DOCKER'
FROM scratch
COPY probe /probe
COPY --chmod=0755 runtime /
COPY --chmod=0755 go /opt/go
DOCKER
docker_reviewed build --network=none --tag "anv-reviewed-$(basename "$fixture_tmp" | tr '[:upper:]' '[:lower:]')" "$fixture_tmp/context" > "$fixture_output/image-build.log"
fixture_image=$(docker_reviewed image ls --no-trunc --quiet "anv-reviewed-$(basename "$fixture_tmp" | tr '[:upper:]' '[:lower:]')" | head -n 1)
sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin ANV_TEST_REVIEWED_IMAGE="$fixture_image" ANV_TEST_REVIEWED_EVIDENCE_DIR="$fixture_output" "$fixture_tmp/guard.test" -test.v '-test.run=^TestReviewedWorkspaceNative|^TestReviewedWorkspaceClosedStandardInput$' > "$fixture_output/native-primitive.log" 2>&1
python3 - "$fixture_output/native-primitive.log" <<'PY'
import pathlib,sys
sys.path.insert(0,'harness')
from reviewed_controls import verify_native_prelude
path=pathlib.Path(sys.argv[1])
verify_native_prelude(path.read_bytes(),path.with_name('guest-mountinfo.raw').read_bytes())
PY
if [ "${ANV_REMOTE_ONLY:-}" = 1 ]; then
  sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin python3 harness/remote_worker.py \
    --binary "$fixture_tmp/anv" --fixture "$fixture_tmp/remote-peer" --backend docker \
    --image "$fixture_image" --probe /probe --output "$fixture_output" \
    --docker-config "$fixture_tmp/config" --prelude "$fixture_output/native-primitive.log"
  python3 - "$fixture_output" "$fixture_tmp/anv" <<'PY'
import hashlib,json,pathlib,subprocess,sys
sys.path.insert(0,'harness')
from remote_receipt import verify_files
directory=pathlib.Path(sys.argv[1]);binary=pathlib.Path(sys.argv[2])
source=subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()
tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}']).decode().strip()
report=json.loads((directory/'remote-work.json').read_bytes())
# Reached only after set-e observed the actual producer's successful exit.
verify_files(report,directory,source,hashlib.sha256(binary.read_bytes()).hexdigest(),'docker',
             lambda revision,name:subprocess.check_output(['git','show',revision+':'+name]),0,tree)
PY
else
  sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin python3 harness/reviewed_workspace.py "$fixture_tmp/anv" "$fixture_tmp/context/probe" "$fixture_image" "$fixture_tmp/config" "$fixture_output" "$(id -u)" "$(id -g)"
fi
