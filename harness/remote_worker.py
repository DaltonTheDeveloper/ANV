"""Actual synthetic loopback SSH -> packaged CLI -> Linux finite guard.

Fixture administrator only. Not VM/OpenSSH-daemon/online/full-product evidence.
"""
import argparse
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import stat
import subprocess
import tempfile
import time
import traceback

from reviewed_candidate import replay_patch
from remote_receipt import validate_report
from reviewed_controls import publish_evidence
from remote_diagnostics import snapshot as failure_snapshot

if not __debug__:
    raise RuntimeError('optimized remote acceptance refused')
ROOT = Path(__file__).resolve().parent.parent
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENV = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
       'API_KEY': 'synthetic-owner-host-only', 'ANV_SYNTHETIC_LEAK': 'synthetic-owner-host-only'}


def bounded(path, limit):
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 <= info.st_size <= limit
    with path.open('rb') as stream:
        raw = stream.read(limit+1)
        assert len(raw) == info.st_size and stream.read(1) == b''
    return raw


def new_file(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        assert stream.write(raw) == len(raw)
        stream.flush(); os.fsync(stream.fileno())


def canonical(value):
    return json.dumps(value, separators=(',', ':')).encode()


def journal_summary(state, backend, image):
    result = []
    for directory in sorted(state.iterdir()):
        assert directory.is_dir() and re.fullmatch('remote-[0-9a-f]{32}', directory.name)
        if backend == 'docker':
            transactions = []
            for intent in sorted(directory.glob('*.intent.json')):
                raw = bounded(intent, 65536); value = json.loads(raw)
                transaction = value['transaction']
                assert re.fullmatch('[0-9a-f]{32}', transaction) and value['image'] == image
                assert bounded(directory/(transaction+'.done'), 128) == b'observed-absent-v1'
                transactions.append({'transaction': transaction, 'intent_base64': base64.b64encode(raw).decode(), 'done_value': 'observed-absent-v1', 'done': True})
        else:
            from podman_cleanup_receipt import _record_chain
            transactions = []
            for first in sorted(directory.glob('*.podman-v2.000.json')):
                transaction = first.name.split('.')[0]
                records = sorted(directory.glob(transaction+'.podman-v2.[0-9][0-9][0-9].json'))
                encoded = [base64.b64encode(bounded(p, 20480)).decode() for p in records]
                _, decoded = _record_chain(encoded)
                assert decoded[0]['intent']['binding']['transaction'] == transaction
                assert decoded[0]['intent']['binding']['image'] == image and decoded[-1]['kind'] == 'done'
                assert any(r['kind'] == 'exec-terminal-ack' for r in decoded)
                transactions.append({'transaction': transaction, 'records': encoded, 'done': True})
        assert transactions
        result.append({'nonce': directory.name.removeprefix('remote-'), 'transactions': transactions})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['binary', 'fixture', 'backend', 'image', 'probe', 'output', 'prelude']:
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--podman-profile', default='')
    parser.add_argument('--podman-url', default='')
    parser.add_argument('--docker-config', default='')
    a = parser.parse_args()
    assert os.geteuid() == 0 and platform.system() == 'Linux'
    assert a.backend in ['docker', 'podman'] and a.probe == ('/probe' if a.backend == 'docker' else '/work-probe')
    assert re.fullmatch('sha256:[0-9a-f]{64}', a.image)
    assert (a.backend == 'podman') == bool(a.podman_profile and a.podman_url)
    git = ['git', '-c', 'safe.directory='+str(ROOT)]
    source = subprocess.check_output(git+['rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert not subprocess.check_output(git+['status', '--porcelain'], cwd=ROOT)
    binary = Path(a.binary).resolve(); fixture = Path(a.fixture).resolve(); out = Path(a.output).resolve()
    assert out.is_dir()
    binary_sha, fixture_sha = SHA(bounded(binary, 128 << 20)), SHA(bounded(fixture, 128 << 20))
    prelude_sha = SHA(bounded(Path(a.prelude), 2 << 20))
    base = Path(tempfile.mkdtemp(prefix='anv-remote-acceptance-'))
    state = base/'state'; state.mkdir(mode=0o700)
    private = base/'private'; private.mkdir(mode=0o700)
    state_identity = (state.lstat().st_dev, state.lstat().st_ino)
    private_identity = (private.lstat().st_dev, private.lstat().st_ino)
    engine_home = base/'engine-home'; engine_home.mkdir(mode=0o700)
    new_file(engine_home/'auth.json', b'{"auths":{}}')
    resource_env = dict(ENV, HOME=str(engine_home), CONTAINERS_CONF=os.devnull,
                        CONTAINERS_REGISTRIES_CONF=os.devnull, REGISTRY_AUTH_FILE=str(engine_home/'auth.json'))
    if a.backend == 'docker':
        executable = next(str(p) for p in [Path('/usr/bin/docker'), Path('/usr/local/bin/docker')] if p.is_file())
        resource_client = [executable, '--config', a.docker_config, '--host=unix:///var/run/docker.sock']
    else:
        assert a.podman_url.startswith('unix:///')
        resource_client = ['/usr/bin/podman', '--remote', '--url='+a.podman_url]
    def resources():
        result = {}
        for kind, args in [('containers', ['ps', '-aq', '--no-trunc', '--filter=label=org.anv.run']),
                           ('volumes', ['volume', 'ls', '-q', '--filter=label=org.anv.run'])]:
            r = subprocess.run(resource_client+args, capture_output=True, env=resource_env, timeout=30)
            assert r.returncode == 0 and len(r.stdout) < 1 << 20
            result[kind] = sorted(r.stdout.decode().splitlines())
        return result
    report = {'classification': 'ACTUAL_LOOPBACK_LINUX_REMOTE_FINITE_GUARD_COMPONENT_ONLY',
              'qualification_pass': False, 'full_product_completion': False, 'vm_qualified': False,
              'online_agent_qualified': False, 'rejected_terminal_status_qualified': False,
              'source_commit': source, 'source_tree': subprocess.check_output(git+['rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
              'binary_sha256': binary_sha, 'producer_claims': {'fixture_sha256': fixture_sha, 'native_prelude_sha256': prelude_sha}, 'driver_sha256': SHA(Path(__file__).read_bytes()),
              'backend': a.backend, 'image': a.image,
              'arch': {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine().lower()], 'uid': os.geteuid(),
              'same_client_worker_binary': True, 'cases': [], 'retained_fixture': str(base)}
    config_dir = Path('/etc/anv'); config = config_dir/'remote-worker.json'
    created_config = config_identity = config_directory_identity = None
    server = None; success = False
    checkpoint_fd=os.open(out/'remote-checkpoint.json',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    def checkpoint(stage):
        value={'classification':'REMOTE_ACCEPTANCE_PENDING_ONLY','qualification_pass':False,'source_commit':source,'binary_sha256':binary_sha,
               'stage':stage,'completed_cases':[r['case'] for r in report['cases']],'fixture':str(base),'state_parent':str(state),'config_path':str(config)}
        raw=canonical(value);assert len(raw)<16384
        os.lseek(checkpoint_fd,0,os.SEEK_SET);os.ftruncate(checkpoint_fd,0)
        offset=0
        while offset<len(raw):
            n=os.write(checkpoint_fd,raw[offset:]);assert n>0;offset+=n
        os.fsync(checkpoint_fd)
    checkpoint('setup')
    def command(name, argv, expected=0, timeout=300):
        checkpoint(name)
        # A real retained pipe proves the finite owner never borrows stdin.
        read_fd, write_fd = os.pipe(); sentinel = b'ANV unconsumed owner input\n'
        os.write(write_fd, sentinel)
        try:
            r = subprocess.run(list(map(str, argv)), stdin=read_fd, capture_output=True, env=ENV, timeout=timeout)
            os.close(write_fd); write_fd = None
            retained = os.read(read_fd, len(sentinel)+1)
            assert os.read(read_fd,1) == b''
        finally:
            if write_fd is not None: os.close(write_fd)
            os.close(read_fd)
        assert len(r.stdout)+len(r.stderr) <= 1 << 20
        for channel, data in [('stdout', r.stdout), ('stderr', r.stderr)]:
            new_file(out/('remote-'+name+'.'+channel), data, 0o644)
        assert retained == sentinel, 'owner stdin was consumed'
        assert r.returncode == expected, (name, r.returncode, r.stderr[-1500:])
        for value in [b'synthetic-project-value', b'synthetic-owner-host-only', b'synthetic-worker-host-only']:
            assert value not in r.stdout+r.stderr, 'synthetic host/project value escaped'
        return r
    try:
        # A durable qualification-false checkpoint precedes source-free allocation.
        report['pending'] = True
        transport = private/'transport.key'
        public = command('keygen', [binary, 'remote-keygen', transport]).stdout
        public_path = private/'transport.pub'; new_file(public_path, public)
        created_config = canonical({'kind': 'anv-public-finite-worker-config-1', 'backend': a.backend, 'image': a.image,
                                    'state_parent': str(state), 'podman_profile': a.podman_profile})
        config_dir.mkdir(mode=0o700)  # Refuse any preexisting operator directory.
        config_directory_identity=(config_dir.stat().st_dev,config_dir.stat().st_ino)
        new_file(config, created_config); config_identity = (config.stat().st_dev, config.stat().st_ino)
        endpoint = private/'endpoint.json'; stats = private/'stats.json'
        peer_log = (private/'peer.log').open('xb')
        server = subprocess.Popen([str(fixture), str(binary), str(public_path), str(endpoint), str(stats)],
                                  stdout=peer_log, stderr=peer_log, env=ENV)
        deadline = time.monotonic()+15
        while not endpoint.exists():
            assert server.poll() is None and time.monotonic() < deadline, 'SSH fixture did not start'
            time.sleep(0.02)
        peer = json.loads(bounded(endpoint, 8192)); assert peer['binary_sha256'] == binary_sha and peer['pid'] == server.pid
        machine = Path('/etc/machine-id').read_text().strip(); boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        profile_value = {'kind': 'anv-remote-worker-profile-1', 'address': peer['address'], 'user': 'anvfixture',
                         'host_key': peer['host_key'], 'key_path': str(transport), 'key_sha256': SHA(bounded(transport, 1024)),
                         'machine': machine, 'boot': boot, 'architecture': report['arch'],
                         'worker_sha256': binary_sha, 'config_sha256': SHA(created_config), 'backend': a.backend}
        profile = private/'profile.json'; profile_raw = canonical(profile_value); new_file(profile, profile_raw)
        wrong = dict(profile_value, boot='00000000-0000-0000-0000-000000000000')
        wrong_path = private/'wrong-profile.json'; wrong_raw = canonical(wrong); new_file(wrong_path, wrong_raw)
        before = resources()
        command('wrong-binding', [binary, 'remote-check', wrong_path, SHA(wrong_raw), a.image], expected=1, timeout=45)
        assert not list(state.iterdir()) and resources() == before
        report['cases'].append({'case': 'wrong-binding', 'owner_exit': 1, 'no_state_allocated': True, 'resources_restored': True})
        command('check', [binary, 'remote-check', profile, SHA(profile_raw), a.image], timeout=180)
        summaries = journal_summary(state, a.backend, a.image); assert [len(r['transactions']) for r in summaries] == [1]
        assert resources() == before
        report['cases'].append({'case': 'source-free-check', 'owner_exit': 0, 'transaction_count': 1, 'nonce': summaries[0]['nonce'], 'resources_restored': True})
        source_dir = base/'source'; source_dir.mkdir(mode=0o700)
        # Same public fixture and manual replay oracle as the existing SDK path.
        parsed = ast.parse((ROOT/'harness/reviewed_workspace.py').read_bytes())
        def literal(name):
            nodes = [n.value for n in ast.walk(parsed) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
            assert len(nodes) == 1; return ast.literal_eval(nodes[0])
        originals = literal('originals'); selected = literal('selectors_')
        for name, data in originals.items(): new_file(source_dir/name, data)
        owner = base/'owner'; keys = base/'keys'; unlock = keys/'unlock.key'
        command('keys-dir', [binary, 'vault-init', keys]); command('project-key', [binary, 'keygen', unlock])
        command('migrate', [binary, '--key-file', unlock, 'migrate', source_dir, 'config.env', owner, source_dir/'.anv'])
        originals['.anv'] = bounded(source_dir/'.anv', 65536)
        metadata = lambda: {n: (s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns, s.st_uid, s.st_gid, s.st_nlink) for n in originals for s in [(source_dir/n).stat()]}
        original_meta = metadata()
        assert bounded(source_dir/'config.env', 65536) == b'API_KEY=synthetic-project-value\n'
        snapshot = base/'snapshot'
        snapshot_digest = command('snapshot', [binary, '--key-file', unlock, 'project-stage', owner, source_dir, snapshot, *selected]).stdout.decode().strip()
        plan = base/'plan.json'
        plan_digest = command('plan', [binary, 'project-change-plan', owner/'owner.pub', snapshot, snapshot_digest, plan,
                                        'created_test.go,nested/note.txt,new-empty.txt', 'obsolete.txt,empty-old.txt']).stdout.decode().strip()
        prefix = [binary, 'remote-work', profile, SHA(profile_raw), 'project-work-changes', owner/'owner.pub', snapshot, snapshot_digest, a.image, plan]
        existing = {p.name for p in state.iterdir()}
        bad_patch = out/'remote-bad-plan.patch'
        command('bad-plan', prefix+['0'*64, bad_patch, a.probe, 'reviewed-change', 'finite-cli-full'], expected=1, timeout=30)
        assert not bad_patch.exists() and {p.name for p in state.iterdir()} == existing and resources() == before
        report['cases'].append({'case': 'bad-local-plan', 'owner_exit': 1, 'no_state_allocated': True, 'resources_restored': True})
        for name, mode, code in [('full', 'full', 0), ('exit7', 'stream-failure', 7)]:
            patch = out/('remote-'+name+'.patch')
            result = command(name, prefix+[plan_digest, patch, a.probe, 'reviewed-change', 'finite-cli-'+mode,
                                         source_dir/'config.env', owner/'vault.bin', unlock, transport], expected=0 if code == 0 else 1)
            for marker in [b'ANV_REVIEWED_CONFINEMENT_OK', b'ANV_REVIEWED_FINITE_STDIN_EOF', b'ANV_REVIEWED_CREATED_TEST', b'PASS']:
                assert marker in result.stdout
            assert ('ANV_REVIEWED_ARCH='+report['arch']).encode() in result.stdout
            assert b'ANV_REVIEWED_FINITE_STDERR' in result.stderr
            assert ('reviewed patch exported (agent exit status '+str(code)+';').encode() in result.stdout
            patch_bytes = bounded(patch, 4 << 20)
            replay_patch(patch_bytes, 'full', 'signed', source,
                         lambda revision, name: subprocess.check_output(git+['show', revision+':'+name], cwd=ROOT))
            assert resources() == before and metadata() == original_meta
            assert all(bounded(source_dir/n, 1 << 20) == b for n, b in originals.items())
            after = {p.name for p in state.iterdir()}; added = after-existing; assert len(added) == 1
            summaries = journal_summary(state, a.backend, a.image)
            current = next(r for r in summaries if 'remote-'+r['nonce'] in added); assert len(current['transactions']) == 2
            report['cases'].append({'case': name, 'owner_exit': 0 if code == 0 else 1, 'verified_guest_exit': code,
                                    'manual_patch_replayed': True, 'originals_unchanged': True, 'resources_restored': True,
                                    'transaction_count': 2, 'patch_sha256': SHA(patch_bytes), 'patch_path': patch.name,
                                    'nonce': current['nonce'],
                                    'stdout_sha256': SHA(result.stdout), 'stderr_sha256': SHA(result.stderr)})
            existing = after
        assert SHA(bounded(binary, 128 << 20)) == binary_sha
        server.send_signal(signal.SIGTERM); assert server.wait(timeout=15) == 0; server = None; peer_log.close()
        report['ssh_peer'] = json.loads(bounded(stats, 16384))
        report['journals'] = journal_summary(state, a.backend, a.image)
        report['owner_stdin_unchanged'] = True
        report['real_process_and_protocol_join'] = True
        report['qualification_pass'] = True; report['pending'] = False
        validate_report(report, source, binary_sha, a.backend, require_teardown=False)
        # Remove only this exact config after all children/streams have joined.
        assert not config_dir.is_symlink() and (config_dir.stat().st_dev,config_dir.stat().st_ino)==config_directory_identity
        assert (config.stat().st_dev, config.stat().st_ino) == config_identity and bounded(config, 65536) == created_config
        config.unlink(); config_dir.rmdir(); success = True
    except BaseException as e:
        report['qualification_pass'] = False; report['failure'] = {'type': type(e).__name__, 'message': str(e), 'traceback': traceback.format_exc()}
        report['failure_state_before_peer_shutdown'] = failure_snapshot(state, private/'stats.json', binary_sha, state_identity, private_identity)
        raise
    finally:
        if server is not None and server.poll() is None:
            server.send_signal(signal.SIGTERM)
            try: server.wait(timeout=15)
            except subprocess.TimeoutExpired: server.kill(); server.wait(timeout=5)
        if not success:
            report['failure_state_after_peer_shutdown'] = failure_snapshot(state, private/'stats.json', binary_sha, state_identity, private_identity)
        report['fixture_config_removed_after_join'] = success
        if report['qualification_pass']:
            validate_report(report, source, binary_sha, a.backend)
        checkpoint('complete' if success else 'failed');os.close(checkpoint_fd)
        allowed = {'remote-checkpoint.json','image-build.log','native-primitive.log','guest-mountinfo.raw','remote-full.patch','remote-exit7.patch'}
        allowed.update('remote-'+name+'.'+channel for name in ['keygen','wrong-binding','check','keys-dir','project-key','migrate','snapshot','plan','bad-plan','full','exit7'] for channel in ['stdout','stderr'])
        ownership=out.stat()
        publish_evidence(out,ownership.st_uid,ownership.st_gid,report,report_name='remote-work.json',allowed_names=allowed)


if __name__ == '__main__':
    main()
