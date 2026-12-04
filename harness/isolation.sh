#!/usr/bin/env bash
set -euo pipefail
GO=${GO:-go}
task_tmp=$(mktemp -d)
server_id=''
network_name="anv-test-$(basename "$task_tmp")"
network_name=${network_name,,}
cleanup() {
 if [ -n "$server_id" ]; then docker_cmd rm --force "$server_id" >/dev/null; fi
 docker_cmd network rm "$network_name" >/dev/null 2>&1 || true
 chmod -R u+w "$task_tmp"
 rm -rf "$task_tmp"
}
trap cleanup EXIT
export DOCKER_CONFIG="$task_tmp/config"
mkdir -m 700 "$DOCKER_CONFIG"
docker_cmd() { env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker --config "$DOCKER_CONFIG" --host=unix:///var/run/docker.sock "$@"; }
docker_cmd info --format '{{.ServerVersion}}'
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -trimpath -o "$task_tmp/probe" ./harness/probe
chmod 0755 "$task_tmp/probe"
cp harness/probe/Dockerfile "$task_tmp/Dockerfile"
docker_cmd build --network=none --tag "$network_name-probe" "$task_tmp"
image_id=$(docker_cmd image inspect "$network_name-probe" --format '{{.Id}}')
docker_cmd network create "$network_name" >/dev/null
server_id=$(docker_cmd run --detach --network "$network_name" "$image_id" server)
server_ip=$(docker_cmd inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server_id")
printf 'synthetic-only\n' > "$task_tmp/marker"
# Positive control: deliberately unguarded synthetic image. Confirms probes can
# observe a supplied host file/env and writable root before testing denials.
docker_cmd run --rm --network "$network_name" --env ANV_SYNTHETIC_LEAK=synthetic-only --mount "type=bind,src=$task_tmp/marker,dst=/synthetic-host-marker,readonly" "$image_id" control "$server_ip:8080"
"$GO" build -trimpath -o "$task_tmp/anv" ./cmd/anv
ANV_SYNTHETIC_LEAK=synthetic-only DOCKER_HOST=tcp://invalid:2375 "$task_tmp/anv" guard "$image_id" /probe guard "$server_ip:8080"

# Image configuration attacks must be refused before execution.
for kind in env volume; do
 cp harness/probe/Dockerfile "$task_tmp/Dockerfile"
 if [ "$kind" = env ]; then printf '\nENV ANV_SYNTHETIC_LEAK=synthetic-only\n' >> "$task_tmp/Dockerfile"; fi
 if [ "$kind" = volume ]; then printf '\nVOLUME /unreviewed\n' >> "$task_tmp/Dockerfile"; fi
 docker_cmd build --network=none --tag "$network_name-$kind" "$task_tmp" >/dev/null
 bad_id=$(docker_cmd image inspect "$network_name-$kind" --format '{{.Id}}')
 if "$task_tmp/anv" guard "$bad_id" /probe guard "$server_ip:8080"; then
  echo "FAIL: image $kind accepted" >&2; exit 1
 fi
 echo "rejected-image-$kind=true"
done
if "$task_tmp/anv" guard "$network_name-probe" /probe; then
 echo 'FAIL: mutable tag accepted' >&2; exit 1
fi
echo 'rejected-mutable-tag=true'

# Secret-bearing acceptance uses only disposable synthetic owner material.
mkdir -m 700 "$task_tmp/owner" "$task_tmp/source"
printf 'reviewed synthetic fixture\n' > "$task_tmp/source/fixture.txt"
manifest_digest=$("$task_tmp/anv" stage "$task_tmp/source" "$task_tmp/snapshot" fixture.txt)
cp harness/probe/Dockerfile "$task_tmp/Dockerfile"
printf '\nLABEL org.anv.manifest.sha256=%s\n' "$manifest_digest" >> "$task_tmp/Dockerfile"
docker_cmd build --network=none --tag "$network_name-trusted" "$task_tmp" >/dev/null
trusted_id=$(docker_cmd image inspect "$network_name-trusted" --format '{{.Id}}')
head -c 32 /dev/urandom > "$task_tmp/key"
printf 'API_KEY=synthetic-selected\nOTHER=synthetic-unselected\n' > "$task_tmp/synthetic.env"
"$task_tmp/anv" import "$task_tmp/synthetic.env" "$task_tmp/owner" "$task_tmp/public.anv" < "$task_tmp/key"
"$task_tmp/anv" owner-init "$task_tmp/owner"
plan_digest=$("$task_tmp/anv" plan "$trusted_id" "$manifest_digest" API_KEY "$task_tmp/plan.json" /probe trusted "$server_ip:8080")
# Harness acts as the synthetic owner; production review happens outside agents.
"$task_tmp/anv" approve "$task_tmp/owner" "$task_tmp/plan.json" "$plan_digest" "$task_tmp/approval.sig"
"$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/plan.json" "$task_tmp/approval.sig" < "$task_tmp/key" > "$task_tmp/trusted.out" 2> "$task_tmp/trusted.err"
if [ "$(cat "$task_tmp/trusted.out")" != 'trusted run completed' ] || [ -s "$task_tmp/trusted.err" ]; then
 echo 'FAIL: trusted output not suppressed' >&2;exit 1
fi
echo 'trusted-selected-keys-and-suppressed-output=true'
if "$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/plan.json" "$task_tmp/approval.sig" < "$task_tmp/key"; then
 echo 'FAIL: replay accepted' >&2;exit 1
fi
echo 'trusted-replay-refused=true'

# A multiline value must not become extra --env-file records. A harmless
# program would succeed regardless of env, so an unsafe transport succeeds here.
mkdir -m 700 "$task_tmp/multiline-owner"
cat > "$task_tmp/multiline.env" <<'SYNTHETIC_MULTILINE'
API_KEY="synthetic-selected
OTHER=synthetic-injected"
SYNTHETIC_MULTILINE
"$task_tmp/anv" import "$task_tmp/multiline.env" "$task_tmp/multiline-owner" "$task_tmp/multiline.anv" < "$task_tmp/key"
"$task_tmp/anv" owner-init "$task_tmp/multiline-owner"
transport_digest=$("$task_tmp/anv" plan "$trusted_id" "$manifest_digest" API_KEY "$task_tmp/transport.json" /probe namespaces)
"$task_tmp/anv" approve "$task_tmp/owner" "$task_tmp/transport.json" "$transport_digest" "$task_tmp/transport-control.sig"
"$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/transport.json" "$task_tmp/transport-control.sig" < "$task_tmp/key" > "$task_tmp/transport-control.out"
test "$(cat "$task_tmp/transport-control.out")" = 'trusted run completed'
"$task_tmp/anv" approve "$task_tmp/multiline-owner" "$task_tmp/transport.json" "$transport_digest" "$task_tmp/transport-negative.sig"
transport_before=$(docker_cmd ps --all --quiet --filter=label=org.anv.run | sort)
if "$task_tmp/anv" trusted-run "$task_tmp/multiline-owner" "$task_tmp/transport.json" "$task_tmp/transport-negative.sig" < "$task_tmp/key"; then
 echo 'FAIL: multiline value crossed line-oriented environment transport' >&2;exit 1
fi
test "$(docker_cmd ps --all --quiet --filter=label=org.anv.run | sort)" = "$transport_before"
echo 'trusted-multiline-env-injection-refused=true'

ANV_TEST_IMAGE="$image_id" "$GO" test ./internal/guard -run '^(TestRealCancellation|TestRealDockerInspectionAndOwnershipRefusals)$' -count=1 -v
echo 'docker-real-inspect-field-and-ownership-refusals=true'

# A missing approval cannot authorize a run.
if "$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/plan.json" "$task_tmp/missing.sig" < "$task_tmp/key"; then
 echo 'FAIL: missing approval accepted' >&2;exit 1
fi
echo 'trusted-missing-approval-refused=true'
# Changing only the nonce preserves valid runtime behavior, so a success here
# would expose a signature-verification bypass rather than a failing program.
python3 - "$task_tmp/plan.json" "$task_tmp/tampered.json" <<'PY'
import json,sys
p=json.load(open(sys.argv[1]));p['nonce']='0'*64
open(sys.argv[2],'w').write(json.dumps(p,separators=(',',':')))
PY
if "$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/tampered.json" "$task_tmp/approval.sig" < "$task_tmp/key"; then
 echo 'FAIL: tampered approval accepted' >&2;exit 1
fi
echo 'trusted-tampered-plan-refused=true'
# The immutable image is correct, but its manifest label must also match.
wrong_digest=$("$task_tmp/anv" plan "$trusted_id" "$(printf '%064d' 0)" API_KEY "$task_tmp/wrong-manifest.json" /probe trusted "$server_ip:8080")
"$task_tmp/anv" approve "$task_tmp/owner" "$task_tmp/wrong-manifest.json" "$wrong_digest" "$task_tmp/wrong-manifest.sig"
if "$task_tmp/anv" trusted-run "$task_tmp/owner" "$task_tmp/wrong-manifest.json" "$task_tmp/wrong-manifest.sig" < "$task_tmp/key"; then
 echo 'FAIL: wrong manifest label accepted' >&2;exit 1
fi
echo 'trusted-wrong-manifest-refused=true'

# Compare actual kernel namespace IDs, not only requested Docker settings.
"$task_tmp/probe" namespaces > "$task_tmp/host-namespaces"
"$task_tmp/anv" guard "$image_id" /probe namespaces > "$task_tmp/guard-namespaces"
python3 - "$task_tmp/host-namespaces" "$task_tmp/guard-namespaces" <<'PYTEST'
import os,sys
read=lambda p:dict(line.strip().split('=',1) for line in open(p))
host,guard=map(read,sys.argv[1:])
assert set(host)==set(guard)=={'pid','mnt','net','uts','ipc','cgroup'}
for name in host:
 assert host[name]==os.readlink('/proc/self/ns/'+name),'invalid host positive control'
 assert guard[name]!=host[name],'shared host namespace: '+name
 print('private-namespace-'+name+'=true')
PYTEST

ANV_TEST_IMAGE="$image_id" ANV_TEST_TRUSTED_IMAGE="$trusted_id" ANV_TEST_MANIFEST="$manifest_digest" "$GO" test ./internal/guard -run TestRealTrustedExpiry -count=1 -v

# Exercise actual CLI signals as well as library context cancellation. Optional
# pinned baseline is built separately to require a real failing-before control.
baseline_args=()
if [ -n "${ANV_REVIEW_BASELINE_REF:-}" ]; then
 mkdir "$task_tmp/baseline"
 git archive "$ANV_REVIEW_BASELINE_REF" | tar -x -C "$task_tmp/baseline"
 (
  cd "$task_tmp/baseline"
  "$GO" build -trimpath -o "$task_tmp/anv-baseline" ./cmd/anv
 )
 baseline_args=("$task_tmp/anv-baseline")
fi
python3 harness/cli_signals.py "$task_tmp/anv" "$trusted_id" "$manifest_digest" "$DOCKER_CONFIG" "${baseline_args[@]}"
