#!/usr/bin/env bash
# Actual synthetic policy controls only; no provider credential or model call.
set -euo pipefail
task_root="$(git rev-parse --show-toplevel)"
cd "$task_root"
task_parent="${ANV_ONLINE_POLICY_EVIDENCE_DIR:?explicit evidence directory required}"
mkdir -m 700 "$task_parent"
task_private="$(mktemp -d "${RUNNER_TEMP:-/tmp}/anv-online-policy.XXXXXXXX")"
mkdir -m 700 "$task_private/docker-config"
task_tag="anv-online-policy-$(basename "$task_private" | tr '[:upper:]' '[:lower:]')"
docker --config "$task_private/docker-config" --host=unix:///var/run/docker.sock build \
  --network=none --tag "$task_tag" examples/online-policy-control \
  > "$task_parent/image-build.log" 2>&1
task_image="$(docker --config "$task_private/docker-config" --host=unix:///var/run/docker.sock \
  image inspect --format '{{.Id}}' "$task_tag")"
python3 - "$task_image" "$task_private/policy.json" "$task_parent/image.json" <<'PY'
import ipaddress,json,re,socket,sys
from pathlib import Path
image,policy,receipt=sys.argv[1:]
assert re.fullmatch('sha256:[0-9a-f]{64}',image)
addresses=sorted({row[4][0] for row in socket.getaddrinfo('api.openai.com',443,socket.AF_INET,socket.SOCK_STREAM)})
assert 1<=len(addresses)<=8 and all(ipaddress.ip_address(x).is_global for x in addresses)
value={'kind':'anv-direct-ip-egress-1','destinations':[{'host':'api.openai.com','addresses':addresses,'port':443}]}
with Path(policy).open('xb') as out:out.write(json.dumps(value,separators=(',',':')).encode())
Path(policy).chmod(0o600)
Path(receipt).write_text(json.dumps({'classification':'SYNTHETIC_ONLINE_POLICY_ONLY','image':image,'policy':value,'real_coding_agent':False,'full_product_completion':False},indent=2)+'\n')
PY
go test -c -o "$task_private/guard.test" ./internal/guard
go test -c -o "$task_private/remote.test" ./internal/remotework
task_python="$(command -v python3)"
sudo -n /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
  ANV_REQUIRE_ROOT_PROTOCOL=1 "$task_private/remote.test" -test.v \
  '-test.run=^TestRemoteWorker(RootOnlineProtocolOrderingAndRefusals|LegacyConfigBytesAndDispatchRemainCanonical)$' \
  > "$task_parent/root-online-protocol.log" 2>&1
python3 - "$task_parent/root-online-protocol.log" <<'PY'
from pathlib import Path
import sys
log=Path(sys.argv[1]).read_text()
assert 'ANV_REMOTE_ROOT_ONLINE_PROTOCOL_PASS' in log
assert '--- PASS: TestRemoteWorkerLegacyConfigBytesAndDispatchRemainCanonical (' in log
PY
sudo -n /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
  ANV_REQUIRE_ONLINE_NATIVE=1 "$task_private/guard.test" -test.v \
  -test.run '^TestOnlineNFTKernelRoundTrip$' \
  > "$task_parent/nft-kernel-roundtrip.log" 2>&1
set +e
sudo -n /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
  ANV_REQUIRE_ONLINE_NATIVE=1 ANV_TEST_ONLINE_IMAGE="$task_image" \
  ANV_TEST_ONLINE_POLICY="$task_private/policy.json" \
  ANV_TEST_ONLINE_PROBE="$task_root/examples/online-policy-control/probe.py" \
  ANV_TEST_ONLINE_PYTHON="$task_python" ANV_TEST_ONLINE_EVIDENCE_DIR="$task_parent" \
  "$task_private/guard.test" -test.v -test.run '^TestOnlineWorkspaceNative$' \
  > "$task_parent/native-policy.log" 2>&1
task_status=$?
set -e
printf '%s\n' "$task_status" > "$task_parent/producer-exit.txt"
# Copy only fixed public result metadata. Never upload the retained private
# originals/auth/state directory or claim a readable JSON proves producer0.
sudo -n "$task_python" - "$task_parent" <<'PY'
import json,os,stat,sys
from pathlib import Path
root=Path(sys.argv[1])
uid=root.stat().st_uid;gid=root.stat().st_gid
for base in root.glob('anv-online-native-*'):
    target=base/'online-native-security.json'
    if not target.exists():continue
    info=target.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=65536
    raw=target.read_bytes();json.loads(raw)
    out=root/'public-native-security.json'
    with out.open('xb') as stream:stream.write(raw)
    os.chown(out,uid,gid);out.chmod(0o644)
PY
if [ "$task_status" -ne 0 ]; then
  exit "$task_status"
fi
python3 - "$task_parent/native-policy.log" <<'PY'
from pathlib import Path
import sys
log=Path(sys.argv[1]).read_text()
assert '--- PASS: TestOnlineWorkspaceNative (' in log and '--- SKIP: TestOnlineWorkspaceNative' not in log
PY
