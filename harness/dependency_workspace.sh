#!/usr/bin/env bash
set -euo pipefail
test -z "$(git status --porcelain)"
dependency_go=${GO:-go}
dependency_tmp=$(mktemp -d)
dependency_output=${ANV_DEPENDENCY_EVIDENCE_DIR:?set a fresh evidence directory}
mkdir -m 700 "$dependency_output" "$dependency_tmp/context" "$dependency_tmp/config"
dependency_docker() { env -i PATH=/usr/local/bin:/usr/bin:/bin docker --config "$dependency_tmp/config" --host=unix:///var/run/docker.sock "$@"; }
test "$("$dependency_go" env GOHOSTOS)" = linux
dependency_arch=$("$dependency_go" env GOHOSTARCH)
case "$dependency_arch" in amd64|arm64) ;; *) exit 2 ;; esac
CGO_ENABLED=0 GOOS=linux GOARCH="$dependency_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$dependency_go" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$dependency_tmp/anv" ./cmd/anv
CGO_ENABLED=0 GOOS=linux GOARCH="$dependency_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$dependency_go" build -trimpath -buildvcs=false -o "$dependency_tmp/context/probe" ./harness/probe
CGO_ENABLED=0 GOOS=linux GOARCH="$dependency_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$dependency_go" test -c -trimpath -buildvcs=false -o "$dependency_tmp/guard.test" ./internal/guard
cp examples/dependencies/Dockerfile "$dependency_tmp/context/Dockerfile"
cp examples/dependencies/project/network.cjs "$dependency_tmp/context/network.cjs"
printf '\nCOPY probe /probe\nCOPY network.cjs /dependency-network.cjs\n' >> "$dependency_tmp/context/Dockerfile"
# Base acquisition is an explicit owner setup step. Guest networking stays none.
dependency_tag="anv-dependency-$(basename "$dependency_tmp" | tr '[:upper:]' '[:lower:]')"
dependency_docker build --network=none --tag "$dependency_tag" "$dependency_tmp/context" > "$dependency_output/image-build.log" 2>&1
dependency_image=$(dependency_docker image inspect --format '{{.Id}}' "$dependency_tag")
sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin ANV_TEST_REVIEWED_IMAGE="$dependency_image" ANV_TEST_REVIEWED_EVIDENCE_DIR="$dependency_output" "$dependency_tmp/guard.test" -test.v '-test.run=^TestReviewedWorkspaceNative|^TestReviewedWorkspaceClosedStandardInput$' > "$dependency_output/native-primitive.log" 2>&1
sudo -n env -i PATH=/usr/local/bin:/usr/bin:/bin python3 harness/dependency_workspace.py "$dependency_tmp/anv" "$dependency_image" "$dependency_tmp/config" "$dependency_output" "$(id -u)" "$(id -g)"
# Keep synthetic sources/state on any failure; the report identifies their path.
rm -rf -- "$dependency_tmp"
