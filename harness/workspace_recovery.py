"""Actual SIGKILL/recovery of one synthetic journaled Linux workspace."""
import json
import os
import pathlib
import selectors
import signal
import stat
import subprocess
import sys
import time

if not __debug__:
    raise RuntimeError('Optimized Python cannot qualify workspace recovery')

binary, snapshot, digest, image, patch, config, state = sys.argv[1:]
state = pathlib.Path(state)
docker = ['/usr/local/bin/docker' if os.path.exists('/usr/local/bin/docker') else '/usr/bin/docker',
          '--config', config, '--host=unix:///var/run/docker.sock']
env = {'PATH': '/usr/local/bin:/usr/bin:/bin'}
def call(args, timeout=30):
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
def objects(tx):
    c = call(docker+['container', 'ls', '--all', '--no-trunc', '--filter=name=^/anv-'+tx+'$', '--format={{.ID}}'])
    v = call(docker+['volume', 'ls', '--filter=name=^anv-work-'+tx+'$', '--format={{.Name}}'])
    assert c.returncode == v.returncode == 0, 'could not establish fixture status'
    return c.stdout.strip(), v.stdout.strip()

assert not state.exists()
assert call([binary, 'runtime-init', str(state)]).returncode == 0
p = subprocess.Popen([binary, '--runtime-state', str(state), 'work', snapshot, digest, image, patch, '/probe', 'hang'],
                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
tx = None
try:
    selector = selectors.DefaultSelector(); selector.register(p.stdout, selectors.EVENT_READ)
    deadline = time.monotonic()+25; started = False
    while time.monotonic() < deadline:
        if selector.select(.1):
            line = p.stdout.readline()
            if b'started' in line:
                started = True; break
            if not line: break
        if p.poll() is not None: break
    selector.close()
    assert started, 'journaled workspace never reached running control'
    records = list(state.glob('*.intent.json'))
    assert len(records) == 1
    tx = records[0].name.removesuffix('.intent.json')
    assert len(tx) == 32 and all(c in '0123456789abcdef' for c in tx)
    cid, volume = objects(tx)
    assert len(cid) == 64 and volume == 'anv-work-'+tx, 'missing live positive control'
    assert call([binary, 'backend-recover', str(state), tx]).returncode != 0, 'active lease was ignored'
    assert objects(tx) == (cid, volume), 'active refusal changed resources'
    p.kill(); p.wait(timeout=10)  # actual uncatchable supervisor termination
    assert objects(tx) == (cid, volume), 'SIGKILL did not produce orphan control'
    assert call(docker+['pause', cid]).returncode == 0, 'paused orphan control unavailable'
    paused = call(docker+['inspect', '--format={{.State.Paused}}', cid])
    assert paused.returncode == 0 and paused.stdout.strip() == 'true'
    recovered = call([binary, 'backend-recover', str(state), tx])
    assert recovered.returncode == 0, recovered.stderr
    assert objects(tx) == ('', ''), 'exact recovery left resources'
    assert call([binary, 'backend-recover', str(state), tx]).returncode == 0, 'recovery not idempotent'
    assert not os.path.exists(patch), 'killed run exported a patch'
    intent = json.loads(records[0].read_text())
    assert set(intent) == {'version', 'backend', 'endpoint', 'engine_sha256', 'image', 'transaction', 'root_identity', 'lease_identity'}
    assert intent['transaction'] == tx and intent['image'] == image and intent['backend'] == 'docker'
    assert (state/(tx+'.container')).read_text() == cid
    assert (state/(tx+'.done')).read_text() == 'observed-absent-v1'
    for file in state.iterdir():
        info = file.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_mode & 0o077 == 0
        assert b'synthetic-workspace-owner-only' not in file.read_bytes()
    print('workspace-private-journal-active-refusal-sigkill-paused-recovery-no-patch=true')
finally:
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try: p.wait(timeout=20)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
    if tx is not None:
        final = call([binary, 'backend-recover', str(state), tx])
        if final.returncode:
            print('Exact synthetic recovery fixture unresolved; private records retained', file=sys.stderr)
