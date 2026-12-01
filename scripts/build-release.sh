#!/usr/bin/env bash
set -euo pipefail
GO=${GO:-go}
release_out=${1:-dist/release}
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
 echo 'Refusing release build from dirty checkout' >&2;exit 1
fi
if [ -e "$release_out" ]; then echo 'Output directory already exists' >&2;exit 1;fi
mkdir -p "$release_out"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
 platform=${target%/*}
 architecture=${target#*/}
 CGO_ENABLED=0 GOOS="$platform" GOARCH="$architecture" "$GO" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$release_out/anv-$platform-$architecture" ./cmd/anv
 chmod 0755 "$release_out/anv-$platform-$architecture"
done
git rev-parse HEAD > "$release_out/SOURCE_COMMIT"
"$GO" version > "$release_out/TOOLCHAIN"
git archive --format=tar --prefix=anv-source/ HEAD | gzip -n > "$release_out/anv-source.tar.gz"
(
 cd "$release_out"
 sha256sum anv-* SOURCE_COMMIT TOOLCHAIN > SHA256SUMS
)
echo "Local artifacts created in $release_out; nothing published."
