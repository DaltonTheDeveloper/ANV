#!/usr/bin/env bash
set -euo pipefail
GO=${GO:-go}
workspace_tmp=$(mktemp -d)
workspace_server=''
workspace_network="anv-work-net-$(basename "$workspace_tmp" | tr '[:upper:]' '[:lower:]')"
cleanup_workspace() {
 if [ -n "$workspace_server" ]; then docker_work rm --force "$workspace_server" >/dev/null; fi
 docker_work network rm "$workspace_network" >/dev/null 2>&1 || true
 chmod -R u+w "$workspace_tmp"; rm -rf "$workspace_tmp"
}
trap cleanup_workspace EXIT
mkdir -m 700 "$workspace_tmp/config" "$workspace_tmp/context" "$workspace_tmp/source" "$workspace_tmp/owner"
docker_work() { env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker --config "$workspace_tmp/config" --host=unix:///var/run/docker.sock "$@"; }
workspace_volumes_before=$(docker_work volume ls --quiet --filter=label=org.anv.run | sort)
test "$("$GO" env GOHOSTOS)" = linux
workspace_arch=$("$GO" env GOHOSTARCH)
case "$workspace_arch" in amd64|arm64) ;; *) exit 2 ;; esac
CGO_ENABLED=0 GOOS=linux GOARCH="$workspace_arch" GOFLAGS='' GOENV=off GOWORK=off GOTOOLCHAIN=local "$GO" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$workspace_tmp/anv" ./cmd/anv
CGO_ENABLED=0 GOOS=linux GOARCH="$workspace_arch" "$GO" build -trimpath -o "$workspace_tmp/context/probe" ./harness/probe
chmod 0755 "$workspace_tmp/context/probe"
workspace_goroot=$("$GO" env GOROOT)
cp -a "$workspace_goroot" "$workspace_tmp/context/go"
python3 - "$workspace_tmp/context/runtime" <<'PUBLIC_RUNTIME'
import pathlib,shutil,subprocess,sys
root=pathlib.Path(sys.argv[1])
# Explicit public OS tools and their loader libraries, never home/repo/config.
for tool in ['/bin/tar','/bin/sleep','/bin/sh','/bin/sed']:
 paths={tool}
 p=subprocess.run(['ldd',tool],capture_output=True,text=True)
 if p.returncode!=0 and 'not a dynamic executable' not in p.stderr+p.stdout:
  raise RuntimeError('cannot identify public tool dependencies')
 paths.update(x for x in p.stdout.split() if x.startswith('/') and pathlib.Path(x).is_file())
 for item in paths:
  dest=root/item.lstrip('/');dest.parent.mkdir(parents=True,exist_ok=True)
  shutil.copy2(item,dest,follow_symlinks=True)
root.chmod(0o755)
for directory in root.rglob("*"):
 if directory.is_dir(): directory.chmod(0o755)
PUBLIC_RUNTIME
cat > "$workspace_tmp/context/Dockerfile" <<'DOCKER'
FROM scratch
COPY probe /probe
COPY --chmod=0755 runtime /
COPY --chmod=0755 go /opt/go
DOCKER
docker_work build --network=none --tag "anv-work-fixture-$(basename "$workspace_tmp" | tr '[:upper:]' '[:lower:]')" "$workspace_tmp/context" >/dev/null
image=$(docker_work image ls --no-trunc --quiet "anv-work-fixture-$(basename "$workspace_tmp" | tr '[:upper:]' '[:lower:]')" | head -n 1)
"$workspace_tmp/anv" backend-check "$image"
echo 'workspace-synthetic-backend-check=true'
ANV_TEST_WORK_IMAGE="$image" "$GO" test -race ./internal/guard -run '^TestRealDockerWorkspaceRecovery$' -count=1 -v
echo 'workspace-real-journal-ownership-engine-and-unresolved-create-controls=true'
"$workspace_tmp/anv" runtime-init "$workspace_tmp/runtime"
docker_work network create "$workspace_network" >/dev/null
workspace_server=$(docker_work run --detach --network "$workspace_network" "$image" /probe server)
workspace_ip=$(docker_work inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$workspace_server")
docker_work run --rm --network "$workspace_network" "$image" /probe reachable "$workspace_ip:8080"
printf 'module example.test/greeting\n\ngo 1.25.0\n' > "$workspace_tmp/source/go.mod"
printf 'package greeting\n\nfunc Greeting() string { return "before" }\n' > "$workspace_tmp/source/greeting.go"
printf 'package greeting\nimport "testing"\nfunc TestGreeting(t *testing.T) { if Greeting() != "after" { t.Fatal("wrong greeting") } }\n' > "$workspace_tmp/source/greeting_test.go"
printf 'API_KEY=synthetic-workspace-owner-only\n' > "$workspace_tmp/source/.env"
mkdir "$workspace_tmp/source/.git"
printf 'synthetic git metadata\n' > "$workspace_tmp/source/.git/config"
head -c 32 /dev/urandom > "$workspace_tmp/key"
"$workspace_tmp/anv" import "$workspace_tmp/source/.env" "$workspace_tmp/owner" "$workspace_tmp/source/.anv" < "$workspace_tmp/key"
digest=$("$workspace_tmp/anv" stage "$workspace_tmp/source" "$workspace_tmp/snapshot" .anv go.mod greeting.go greeting_test.go)
# Control: the selected fixture's test must fail before the coding program edits.
if "$workspace_tmp/anv" work "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/before.patch" /probe work-test > "$workspace_tmp/before.log" 2>&1; then
 echo 'FAIL: unedited test unexpectedly passed' >&2;exit 1
fi
if ! grep -q "wrong greeting" "$workspace_tmp/before.log"; then
 cat "$workspace_tmp/before.log" >&2
 echo "FAIL: workspace control never reached the selected test" >&2; exit 1
fi
if [ ! -f "$workspace_tmp/before.patch" ] || [ -s "$workspace_tmp/before.patch" ]; then
 cat "$workspace_tmp/before.log" >&2
 echo "FAIL: initial test did not produce an empty review patch" >&2;exit 1
fi
printf 'change greeting\n' | ANV_SYNTHETIC_LEAK=synthetic-only "$workspace_tmp/anv" --runtime-state "$workspace_tmp/runtime" work "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/change.patch" /probe work-edit "$workspace_ip:8080" "$workspace_tmp/source/.env" "$workspace_tmp/owner/vault.bin"
grep -q '^+func Greeting() string { return "after" }' "$workspace_tmp/change.patch"
grep -q 'return "before"' "$workspace_tmp/source/greeting.go"
test "$(cat "$workspace_tmp/source/.env")" = 'API_KEY=synthetic-workspace-owner-only'
mkdir "$workspace_tmp/apply"
cp "$workspace_tmp/source/greeting.go" "$workspace_tmp/apply/greeting.go"
(cd "$workspace_tmp/apply" && patch -f -F 0 -p1 < "$workspace_tmp/change.patch")
grep -q 'return "after"' "$workspace_tmp/apply/greeting.go"
echo 'workspace-edit-test-patch-original-retention=true'
# New migrated-project path requires the owner's signed projection. Retained,
# unhidden dotenv input and its exact copy must be refused before snapshot output.
mkdir -m 700 "$workspace_tmp/project"
cp "$workspace_tmp/source/"{go.mod,greeting.go,greeting_test.go} "$workspace_tmp/project/"
printf 'API_KEY=synthetic-workspace-owner-only\n' > "$workspace_tmp/project/config.env"
"$workspace_tmp/anv" migrate "$workspace_tmp/project" config.env "$workspace_tmp/migrated-owner" "$workspace_tmp/project/.anv" < "$workspace_tmp/key"
cp "$workspace_tmp/project/config.env" "$workspace_tmp/project/copied.env"
for excluded in config.env copied.env; do
 if "$workspace_tmp/anv" project-stage "$workspace_tmp/migrated-owner" "$workspace_tmp/project" "$workspace_tmp/rejected-$excluded" "$excluded" < "$workspace_tmp/key"; then
  echo 'FAIL: known original projected' >&2;exit 1
 fi
 test ! -e "$workspace_tmp/rejected-$excluded"
done
project_digest=$("$workspace_tmp/anv" project-stage "$workspace_tmp/migrated-owner" "$workspace_tmp/project" "$workspace_tmp/project-snapshot" .anv go.mod greeting.go greeting_test.go < "$workspace_tmp/key")
if "$workspace_tmp/anv" project-work "$workspace_tmp/migrated-owner/owner.pub" "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/legacy-downgrade.patch" /probe work-test; then
 echo 'FAIL: migrated workflow accepted legacy snapshot' >&2;exit 1
fi
test ! -e "$workspace_tmp/legacy-downgrade.patch"
printf 'change greeting\n' | ANV_SYNTHETIC_LEAK=synthetic-only "$workspace_tmp/anv" --runtime-state "$workspace_tmp/runtime" project-work "$workspace_tmp/migrated-owner/owner.pub" "$workspace_tmp/project-snapshot" "$project_digest" "$image" "$workspace_tmp/project.patch" /probe work-edit "$workspace_ip:8080" "$workspace_tmp/project/config.env" "$workspace_tmp/migrated-owner/vault.bin"
grep -q '^+func Greeting() string { return "after" }' "$workspace_tmp/project.patch"
grep -q 'return "before"' "$workspace_tmp/project/greeting.go"
test "$(cat "$workspace_tmp/project/config.env")" = 'API_KEY=synthetic-workspace-owner-only'
echo 'workspace-migrated-signed-projection-edit-test-patch-original-retention=true'
python3 harness/workspace_pty.py "$workspace_tmp/anv" "$workspace_tmp/snapshot" "$digest" "$workspace_tmp/project-snapshot" "$project_digest" "$workspace_tmp/migrated-owner/owner.pub" "$image" "${ANV_PTY_EVIDENCE_DIR:-$workspace_tmp/pty-out}" "$workspace_tmp/config" "$workspace_tmp/source/greeting.go" "$workspace_tmp/project/greeting.go" "$workspace_tmp/runtime"
for attack in work-link work-oversize; do
 if "$workspace_tmp/anv" work "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/$attack.patch" /probe "$attack"; then
  echo "FAIL: $attack accepted" >&2;exit 1
 fi
 test ! -e "$workspace_tmp/$attack.patch"
 echo "workspace-rejected-$attack=true"
done

python3 harness/workspace_signals.py "$workspace_tmp/anv" "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/cancel.patch" "$workspace_tmp/config"
python3 harness/workspace_recovery.py "$workspace_tmp/anv" "$workspace_tmp/snapshot" "$digest" "$image" "$workspace_tmp/killed.patch" "$workspace_tmp/config" "$workspace_tmp/recovery-runtime"

test "$(docker_work volume ls --quiet --filter=label=org.anv.run | sort)" = "$workspace_volumes_before"
echo "workspace-private-memory-volume-cleanup=true"

GO="$GO" bash scripts/demo-workspace.sh "$image"
echo "workspace-streamed-shell-demo=true"
