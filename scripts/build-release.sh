#!/usr/bin/env bash
set -euo pipefail
GO=${GO:-go}
release_out=${1:-dist/release}
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
 echo 'Refusing candidate build from dirty checkout' >&2;exit 1
fi
if [ -e "$release_out" ]; then echo 'Output directory already exists' >&2;exit 1;fi
platform=$("$GO" env GOHOSTOS)
architecture=$("$GO" env GOHOSTARCH)
case "$platform/$architecture" in
 linux/amd64|linux/arm64|darwin/amd64|darwin/arm64|windows/amd64|windows/arm64) ;;
 *) echo 'Unsupported native build host' >&2;exit 1;;
esac
# macOS privacy depends on actual native ACL APIs. Never package an API-less
# cross-build as a usable native vault. Assemble six separate native outputs.
cgo=0
if [ "$platform" = darwin ]; then cgo=1;fi
suffix=''
if [ "$platform" = windows ]; then suffix=.exe;fi
build_python=${ANV_BUILD_PYTHON:-python3}
mkdir -p "$release_out"
CGO_ENABLED="$cgo" GOOS="$platform" GOARCH="$architecture" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$release_out/anv-$platform-$architecture$suffix" ./cmd/anv
chmod 0755 "$release_out/anv-$platform-$architecture$suffix"
cp LICENSE THIRD_PARTY_NOTICES.md "$release_out/"
git rev-parse HEAD > "$release_out/SOURCE_COMMIT"
"$GO" version > "$release_out/TOOLCHAIN"
printf '%s\n' "native=$platform/$architecture" "CGO_ENABLED=$cgo" > "$release_out/BUILD_PROFILE"
"$build_python" scripts/source-archive.py "$release_out/anv-source.tar.gz"
"$build_python" - "$release_out" <<'CHECKSUMS'
import hashlib,pathlib,sys
root=pathlib.Path(sys.argv[1])
files=sorted((p for p in root.iterdir() if p.is_file()), key=lambda p:p.name)
(root/'SHA256SUMS').write_bytes(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in files).encode('utf-8'))
CHECKSUMS
echo "Native candidate created in $release_out; assemble all six native-tested outputs. Nothing published."
