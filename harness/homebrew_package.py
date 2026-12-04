"""Dedicated native macOS local-formula fixture; no tap publication.

Requires preinstalled native Homebrew/Ruby and sandbox-exec. Unknown/failing
installation state is retained, never repaired by force/cleanup/bootstrap.
Its root-staged public dependency data is consumed only inside the unchanged
unprivileged offline policy; the official core snapshot is not a Git checkout.
"""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT/'packaging'))
import build_homebrew

PROFILE = ('(version 1) (allow default) (deny network*) '
           '(allow network* network-outbound (subpath (param "ANV_TMP")))')
VERSION_OUTPUT = b'anv 0.1.0-rc.1 (experimental; see RELEASE_GATE.json)\n'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exists(path):
    return os.path.lexists(path)


def identity(path):
    s = path.lstat()
    return s.st_dev, s.st_ino


def main():
    if not __debug__:
        raise RuntimeError('Optimized validation refused')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native_directory')
    parser.add_argument('output')
    parser.add_argument('--install-fixture', action='store_true', required=True)
    parser.add_argument('--custom-prefix')
    parser.add_argument('--fixture-context')
    parser.add_argument('--existing-output', action='store_true')
    args = parser.parse_args()
    assert platform.system() == 'Darwin' and os.geteuid() != 0
    arch = {'x86_64': 'amd64', 'arm64': 'arm64'}[platform.machine().lower()]
    from homebrew_fixture import load_context, require_unprivileged, read_regular, read_staged_gem_archive, checked_bundle_mapping, check_core_registration, CORE_PIN, GEM_LIMIT
    context = None
    if args.custom_prefix:
        assert args.fixture_context and args.existing_output
        context = load_context(args.fixture_context)
        prefix = Path(args.custom_prefix)
        assert prefix == ROOT.parent/'prefix' and prefix == prefix.resolve(strict=True)
        assert prefix.stat().st_uid == os.getuid() and prefix.stat().st_mode & 0o022 == 0
        assert prefix not in [Path('/opt/homebrew'),Path('/usr/local')]
        expected_repository = prefix
    else:
        assert not args.fixture_context and not args.existing_output
        prefix = Path('/opt/homebrew' if arch == 'arm64' else '/usr/local')
        expected_repository = prefix if arch == 'arm64' else prefix/'Homebrew'
    brew = prefix/'bin/brew'
    assert brew.is_file() and Path('/usr/bin/sandbox-exec').is_file(), 'Cached native Homebrew/sandbox prerequisite'
    brew_file = brew.resolve(strict=True)
    assert brew_file == expected_repository/'bin/brew'
    assert not prefix.is_symlink() and not expected_repository.is_symlink()
    prefix_identity, repository_identity = identity(prefix), identity(expected_repository)
    brew_identity, brew_sha = identity(brew_file), sha(brew_file)
    source = context['source_commit'] if context else subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert re.fullmatch('[0-9a-f]{40}',source)
    if context is None:
        assert not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)
    native = Path(args.native_directory).resolve()
    report = json.loads((native/'native-core.json').read_bytes())
    assert report['source_commit'] == source and report['target'] == 'darwin/'+arch
    observed = report['runner_observations']
    assert observed['system'] == 'darwin' and observed['architecture'] == arch
    assert observed['execution_method'] == 'native' and observed['translated'] is False
    assert report['two_clean_native_builds_identical'] is True
    binary = native/f'build-a/anv-darwin-{arch}'
    binary_sha = sha(binary)
    assert binary_sha == report['candidate_sha256'] == sha(native/f'build-b/anv-darwin-{arch}') == sha(native/'anv')
    for build in ('build-a', 'build-b'):
        assert (native/build/'SOURCE_COMMIT').read_text().strip() == source
    out = Path(args.output).resolve()
    assert not out.is_relative_to(ROOT), 'Evidence must stay outside checkout'
    if args.existing_output:
        assert context and out.is_dir() and not out.is_symlink() and out.stat().st_uid == os.getuid()
        assert set(p.name for p in out.iterdir()) == {'setup-commands.jsonl','setup-pending.json'}
    else:
        out.mkdir(mode=0o755, exist_ok=False)
    # Darwin AF_UNIX pathname limits also apply to Homebrew's nested IPC.
    fixture = Path(tempfile.mkdtemp(prefix='anv-brew-', dir='/private/tmp')).resolve()
    for name in ['home', 'cache', 'tmp', 'logs']:
        (fixture/name).mkdir(mode=0o700)
    ipc_root = (fixture/'tmp').resolve(strict=True)
    assert ipc_root == fixture/'tmp' and not ipc_root.is_symlink()
    ipc_identity = identity(ipc_root)
    retained = fixture/'home/synthetic-owner'
    retained.mkdir(mode=0o700)
    originals = {'.env': b'API_KEY=synthetic-brew-retained-control\n',
                 'vault.bin': b'synthetic-brew-retained-encrypted-vault\n',
                 'unrelated.txt': b'synthetic-brew-unrelated\n'}
    original_metadata = {}
    for name, data in originals.items():
        p = retained/name
        p.write_bytes(data)
        s = p.stat()
        original_metadata[name] = (s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns)
    user = pwd.getpwuid(os.getuid()).pw_name
    env = {'PATH': str(prefix/'bin')+':/usr/bin:/bin:/usr/sbin:/sbin',
           'HOME': str(fixture/'home'), 'TMPDIR': str(fixture/'tmp')+'/',
           'USER': user, 'LOGNAME': user, 'SHELL': '/bin/bash', 'LC_ALL': 'C',
           'HOMEBREW_CACHE': str(fixture/'cache'), 'HOMEBREW_TEMP': str(fixture/'tmp'),
           'HOMEBREW_LOGS': str(fixture/'logs'), 'HOMEBREW_NO_ANALYTICS': '1',
           'HOMEBREW_NO_AUTO_UPDATE': '1', 'HOMEBREW_NO_INSTALL_FROM_API': '1',
           'HOMEBREW_NO_INSTALL_CLEANUP': '1', 'HOMEBREW_NO_INSTALL_UPGRADE': '1',
           'HOMEBREW_NO_AUTOREMOVE': '1',
           'HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK': '1', 'HOMEBREW_NO_ENV_HINTS': '1'}
    if context:
        env['HOMEBREW_AVOID_NESTED_SANDBOXING'] = '1'
    pending = {'classification': 'PENDING_LOCAL_HOMEBREW_FIXTURE', 'source_commit': source,
               'retained_fixture': str(fixture), 'full_product_completion': False}
    if context:
        pending['native_process_identity'] = require_unprivileged()
    build_homebrew.write_new(out/'pending.json', (json.dumps(pending, indent=2)+'\n').encode())
    build_homebrew.write_new(out/'commands.jsonl', b'')
    commands = []
    tap, formula_path, formula_sha, tap_identity = None, None, None, None
    namespace, namespace_identity = None, None
    keg, keg_identity = None, None
    held_archives = {}
    pinned_gem_inputs = {}
    if context:
        for name,key in [('Gemfile','gemfile_sha256'),('Gemfile.lock','lock_sha256')]:
            path=prefix/'Library/Homebrew'/name
            pinned_gem_inputs[path]=(context['formula_test_gem_identities']['inputs'][name],context['formula_test_gems'][key])
    def command(argv, expected=0, sandboxed=True):
        assert 'HOMEBREW_USE_RUBY_FROM_PATH' not in env
        if context:
            actual = require_unprivileged()
            assert (actual['uid'],actual['gid']) == (context['account']['uid'],context['account']['gid'])
            assert actual['kernel_supplementary_groups'] == [actual['gid']]
            check_core_registration(context,prefix)
        assert not prefix.is_symlink() and identity(prefix) == prefix_identity
        assert not expected_repository.is_symlink() and identity(expected_repository) == repository_identity
        assert brew.resolve(strict=True) == brew_file and identity(brew_file) == brew_identity and sha(brew_file) == brew_sha
        assert not ipc_root.is_symlink() and identity(ipc_root) == ipc_identity
        assert ipc_root.stat().st_uid == os.geteuid() and ipc_root.stat().st_mode & 0o077 == 0
        assert all(sha(path) == digest for path, digest in held_archives.items())
        for path,(expected_identity,digest) in pinned_gem_inputs.items():
            s=path.lstat()
            assert [s.st_dev,s.st_ino,s.st_size]==expected_identity and sha(path)==digest
        if namespace is not None:
            assert not namespace.is_symlink() and identity(namespace) == namespace_identity
        if tap is not None:
            assert not tap.is_symlink() and identity(tap) == tap_identity
            assert sha(formula_path) == formula_sha
        if keg is not None:
            assert not keg.is_symlink() and identity(keg) == keg_identity
        actual = (['/usr/bin/sandbox-exec', '-D', 'ANV_TMP='+str(ipc_root), '-p', PROFILE]
                  if sandboxed else []) + [str(x) for x in argv]
        run = subprocess.run(actual, cwd=fixture, env=env, stdin=subprocess.DEVNULL,
                             close_fds=True, capture_output=True, timeout=180)
        assert len(run.stdout) <= 1 << 20 and len(run.stderr) <= 1 << 20
        row = {'argv': actual, 'exit_code': run.returncode,
               'stdout': run.stdout.decode('utf-8', 'strict'), 'stderr': run.stderr.decode('utf-8', 'strict')}
        commands.append(row)
        with (out/'commands.jsonl').open('a') as stream:
            stream.write(json.dumps(row)+'\n')
            stream.flush()
            os.fsync(stream.fileno())
        assert run.returncode == expected, 'Fixture command failed; retain state and do not bootstrap/force cleanup'
        return run.stdout
    # A working client outside and a specific EPERM/EACCES inside distinguish
    # actual network denial from a broken sandbox/interpreter/client.
    class Handler(BaseHTTPRequestHandler):
        requests = 0
        def do_GET(self):
            Handler.requests += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ANV_BREW_NETWORK_POSITIVE\n')
        def log_message(self, *unused):
            pass
    class IPv6HTTPServer(HTTPServer):
        address_family = socket.AF_INET6
    servers = []
    client = ("import socket,sys\ntry:\n s=socket.create_connection((sys.argv[1],int(sys.argv[2])),2)\n"
              " s.sendall(b'GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n')\n data=b''\n"
              " while True:\n  part=s.recv(4096)\n  if not part:break\n  data+=part\n"
              " s.close();assert data.endswith(b'ANV_BREW_NETWORK_POSITIVE\\n');print('ANV_NETWORK_REACHED')\n"
              "except OSError as e:\n print('ANV_NETWORK_ERRNO='+str(e.errno));sys.exit(77 if e.errno in (1,13) else 3)\n")
    try:
        for host, factory in [('127.0.0.1', HTTPServer), ('::1', IPv6HTTPServer)]:
            server = factory((host, 0), Handler)
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
            try:
                thread.start()
            except BaseException:
                server.server_close()
                raise
            servers.append((host, server, thread))
            assert command([sys.executable, '-c', client, host, str(server.server_port)], sandboxed=False) == b'ANV_NETWORK_REACHED\n'
        assert command([sys.executable, '-c', "print('ANV_BREW_SANDBOX_STARTED')"]) == b'ANV_BREW_SANDBOX_STARTED\n'
        for host, server, _ in servers:
            denial = command([sys.executable, '-c', client, host, str(server.server_port)], expected=77)
            assert denial in [b'ANV_NETWORK_ERRNO=1\n', b'ANV_NETWORK_ERRNO=13\n'] and Handler.requests == 2
    finally:
        for _, server, thread in servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            assert not thread.is_alive()
    # Only the fixture's private temporary tree may carry Homebrew's own IPC.
    # Outside-path refusal uses our own fresh socket, never an operator socket.
    ipc = ("import socket,sys,os\ncreated=False\nlistener=socket.socket(socket.AF_UNIX)\n"
           "try:\n listener.settimeout(2);listener.bind(sys.argv[1]);created=True;listener.listen(1)\n"
           " client=socket.socket(socket.AF_UNIX);client.settimeout(2);client.connect(sys.argv[1])\n"
           " peer,_=listener.accept();client.sendall(b'ANV_PRIVATE_IPC');assert peer.recv(64)==b'ANV_PRIVATE_IPC'\n"
           " peer.close();client.close();print('ANV_PRIVATE_IPC_REACHED')\n"
           "except OSError as e:\n print('ANV_IPC_ERRNO='+str(e.errno));sys.exit(77 if e.errno in (1,13) else 3)\n"
           "finally:\n listener.close()\n if created:os.unlink(sys.argv[1])\n")
    connect_ipc = ("import socket,sys\ns=socket.socket(socket.AF_UNIX);s.settimeout(2)\n"
                   "try:\n s.connect(sys.argv[1]);s.sendall(b'ANV_CONNECT_CONTROL');print('ANV_IPC_CONNECTED')\n"
                   "except OSError as e:\n print('ANV_IPC_ERRNO='+str(e.errno));sys.exit(77 if e.errno in (1,13) else 3)\n"
                   "finally:s.close()\n")
    outside_ipc = fixture/'outside-control.sock'
    inside_ipc = ipc_root/'inside-control.sock'
    assert not exists(outside_ipc) and not exists(inside_ipc)
    assert command([sys.executable, '-c', ipc, inside_ipc]) == b'ANV_PRIVATE_IPC_REACHED\n'
    sibling = fixture/'tmp-sibling'
    sibling.mkdir(mode=0o700)
    alias = ipc_root/'outside-alias'
    alias.symlink_to(sibling, target_is_directory=True)
    alias_identity = identity(alias)
    outside_paths = [outside_ipc, sibling/'sibling.sock', ipc_root/'..'/'dotdot.sock', alias/'alias.sock']
    assert all(len(os.fsencode(path)) <= 100 for path in [inside_ipc, *outside_paths]), 'Darwin IPC path bound'
    for path in outside_paths:
        assert not exists(path)
        assert command([sys.executable, '-c', ipc, path], sandboxed=False) == b'ANV_PRIVATE_IPC_REACHED\n'
        denied_ipc = command([sys.executable, '-c', ipc, path], expected=77)
        assert denied_ipc in [b'ANV_IPC_ERRNO=1\n', b'ANV_IPC_ERRNO=13\n'] and not exists(path)
        listener = socket.socket(socket.AF_UNIX)
        listener.settimeout(0.2)
        socket_identity = None
        try:
            listener.bind(str(path))
            socket_identity = identity(path)
            listener.listen(1)
            assert command([sys.executable, '-c', connect_ipc, path], sandboxed=False) == b'ANV_IPC_CONNECTED\n'
            connection, _ = listener.accept()
            with connection:
                assert connection.recv(64) == b'ANV_CONNECT_CONTROL'
            denied_connect = command([sys.executable, '-c', connect_ipc, path], expected=77)
            assert denied_connect in [b'ANV_IPC_ERRNO=1\n', b'ANV_IPC_ERRNO=13\n']
            try:
                unexpected, _ = listener.accept()
            except socket.timeout:
                pass
            else:
                unexpected.close()
                raise AssertionError('Outside-path connection reached listener')
        finally:
            listener.close()
            if socket_identity is not None:
                assert not path.is_symlink() and identity(path) == socket_identity
                path.unlink()
    assert alias.is_symlink() and identity(alias) == alias_identity and alias.readlink() == sibling
    alias.unlink()
    assert not exists(outside_ipc) and not exists(inside_ipc)
    brew_version = command([brew, '--version']).decode('utf-8', 'strict')
    assert brew_version.startswith('Homebrew ')
    brew_config = command([brew, 'config']).decode('utf-8', 'strict')
    for name in ['HOMEBREW_NO_AUTOREMOVE', 'HOMEBREW_NO_INSTALL_CLEANUP', 'HOMEBREW_NO_INSTALL_UPGRADE',
                 'HOMEBREW_NO_AUTO_UPDATE', 'HOMEBREW_NO_INSTALL_FROM_API', 'HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK']:
        assert name+': set' in brew_config, 'Homebrew must recognize the fixed no-mutation/cache settings'
    if context:
        assert 'HOMEBREW_AVOID_NESTED_SANDBOXING: set' in brew_config
        # The supported opt-in must really detect our outer sandbox, refuse
        # privilege/default-prefix prerequisites and select no inner sandbox.
        ruby_check = ("require 'sandbox'; require 'json'; require 'fiddle'; "
                      "raise unless Sandbox.nested_sandbox? && Sandbox.avoid_nested_sandboxing?; "
                      "raise if Homebrew.default_prefix?; "
                      "raise unless Fiddle::SIZEOF_INT == 4; "
                      "g=Fiddle::Function.new(Fiddle.dlopen('/usr/lib/libSystem.B.dylib')['getgroups'], "
                      "[Fiddle::TYPE_INT,Fiddle::TYPE_VOIDP],Fiddle::TYPE_INT); "
                      "n=g.call(0,0); raise unless n.between?(0,16); "
                      "b=\"\\0\"*([n,1].max*4); raise unless g.call(n,b)==n; "
                      "kernel=b.unpack('I*').take(n); raise unless kernel==[Process.gid]; "
                      "puts JSON.generate({ruby: RbConfig.ruby, prefix: HOMEBREW_PREFIX.to_s, "
                      "repository: HOMEBREW_REPOSITORY.to_s, uid: Process.uid, groups: Process.groups, "
                      "kernel_supplementary_groups: kernel})")
        fact = json.loads(command([brew,'ruby','-e',ruby_check]))
        assert fact['prefix'] == fact['repository'] == str(prefix) and fact['uid'] == os.getuid()
        assert fact['kernel_supplementary_groups'] == [os.getgid()]
        assert type(fact['groups']) is list and all(type(g) is int for g in fact['groups'])
        assert len(fact['groups']) == len(set(fact['groups'])) and os.getgid() in fact['groups']
        assert set(fact['groups']) <= set(context['account']['directory_groups'])
        ruby = Path(fact['ruby']).resolve(strict=True)
        assert ruby.is_relative_to(prefix/'Library/Homebrew/vendor/portable-ruby')
        assert ruby.is_file() and not ruby.stat().st_mode & 0o022
        # Root queried sudoers before dropping UID; this harmless actual attempt
        # must also fail OUTSIDE the policy, so a sandbox refusal cannot pass it.
        command(['/usr/bin/sudo','-n','/usr/bin/true'],expected=1,sandboxed=False)
    assert command([brew, '--prefix']).decode().strip() == str(prefix)
    repository = Path(command([brew, '--repository']).decode().strip())
    assert repository == expected_repository
    assert repository.is_dir() and not repository.is_symlink()
    cellar = Path(command([brew, '--cellar']).decode().strip())
    assert cellar == prefix/'Cellar'
    before = command([brew, 'list', '--formula', '--versions'])
    assert not any(line.split()[0].endswith('anv-development') for line in before.decode().splitlines())
    rack = cellar/'anv-development'
    assert not exists(rack) and not exists(prefix/'bin/anv') and not exists(prefix/'opt/anv-development')
    a, b = out/'build-a', out/'build-b'
    package_sha = build_homebrew.build(binary, binary_sha, arch, source, a)
    assert package_sha == build_homebrew.build(binary, binary_sha, arch, source, b)
    archive = a/f'anv-development-darwin-{arch}.tar.gz'
    assert sha(archive) == package_sha == sha(b/archive.name)
    held_archives = {archive: package_sha, b/archive.name: package_sha}
    tap_root = repository/'Library/Taps'
    assert not tap_root.is_symlink()
    tap_root.mkdir(mode=0o755, exist_ok=True)
    namespace = tap_root/('anv-fixture-'+secrets.token_hex(8))
    namespace.mkdir(mode=0o755)
    namespace_identity = identity(namespace)
    created_tap = namespace/'homebrew-development'
    created_tap.mkdir(mode=0o755)
    (created_tap/'Formula').mkdir(mode=0o755)
    formula_path = created_tap/'Formula/anv-development.rb'
    build_homebrew.write_new(formula_path, (a/'anv-development.rb').read_bytes())
    formula_sha = sha(formula_path)
    tap_identity, tap = identity(created_tap), created_tap
    full_tap = namespace.name+'/development'
    full_formula = full_tap+'/anv-development'
    command(['/usr/bin/git', '-C', tap, 'init', '--quiet'])
    command([brew, 'install', '--formula', '--build-from-source', full_formula])
    assert sha(archive) == package_sha and sha(b/archive.name) == package_sha
    assert rack.is_dir() and not rack.is_symlink()
    versions = list(rack.iterdir())
    assert len(versions) == 1 and versions[0].name == build_homebrew.VERSION
    keg, keg_identity = versions[0], identity(versions[0])
    installed = keg/'bin/anv'
    assert installed.is_file() and not installed.is_symlink() and sha(installed) == binary_sha
    installed_stat = installed.lstat()
    installed_mode = stat.S_IMODE(installed_stat.st_mode)
    # Keep the actual native facts even if the pinned Homebrew cleaner's exact
    # executable normalization refuses. Archive mode remains independently 0755.
    pending['installed_binary_metadata'] = {'mode': installed_mode,
            'uid': installed_stat.st_uid, 'gid': installed_stat.st_gid,
            'links': installed_stat.st_nlink, 'expected_mode': 0o555}
    (out/'pending.json').write_text(json.dumps(pending, indent=2)+'\n')
    assert stat.S_ISREG(installed_stat.st_mode) and installed_stat.st_nlink == 1
    assert (installed_stat.st_uid,installed_stat.st_gid) == (os.getuid(),os.getgid())
    # Homebrew Cleaner sets executable keg files to 0555, removing owner-write.
    assert installed_mode == 0o555
    assert (prefix/'bin/anv').is_symlink() and (prefix/'bin/anv').resolve() == installed.resolve()
    assert command([installed, 'version']) == VERSION_OUTPUT
    if context:
        # Fetch-only root setup supplied checksum-locked public archives. Only
        # this dropped account, inside the unchanged policy, may load/build them.
        api=command([ruby,'--disable-gems','-rrbconfig','-e','puts RbConfig::CONFIG.fetch("ruby_version")']).decode().strip()
        assert re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',api)
        gem_home=prefix/'Library/Homebrew/vendor/bundle/ruby'/api
        assert gem_home==gem_home.resolve(strict=True) and gem_home.is_dir()
        assert gem_home.stat().st_uid==os.getuid() and gem_home.stat().st_mode & 0o022==0
        gem_cache=gem_home/'cache'
        gem_cache.mkdir(mode=0o755,exist_ok=True)
        assert not gem_cache.is_symlink() and gem_cache.stat().st_uid==os.getuid() and gem_cache.stat().st_mode & 0o022==0
        for item in context['formula_test_gems']['archives']:
            raw=read_staged_gem_archive(context,item)
            target=gem_cache/(item['name']+'-'+item['version']+'.gem')
            if exists(target):
                assert read_regular(target,GEM_LIMIT)[0]==raw
            else:
                build_homebrew.write_new(target,raw)
            assert target.stat().st_uid==os.getuid() and target.stat().st_mode & 0o022==0
        bundle=ruby.parent/'bundle'
        assert bundle.is_file() and not bundle.is_symlink() and bundle.stat().st_uid==os.getuid()
        saved_env=env.copy()
        env.update({'PATH':str(ruby.parent)+':'+env['PATH'],'GEM_HOME':str(gem_home),'GEM_PATH':str(gem_home),
                    'BUNDLE_GEMFILE':str(prefix/'Library/Homebrew/Gemfile'),'BUNDLE_WITH':'formula_test',
                    'BUNDLE_PATH':str(prefix/'Library/Homebrew/vendor/bundle'),
                    'BUNDLE_CACHE_PATH':str(gem_cache),'BUNDLE_DISABLE_SHARED_GEMS':'true',
                    'BUNDLE_FROZEN':'true','BUNDLE_IGNORE_CONFIG':'1',
                    'BUNDLE_JOBS':'1','BUNDLE_RETRY':'0',
                    'BUNDLE_USER_HOME':str(fixture/'home/.bundle'),'BUNDLE_USER_CACHE':str(fixture/'cache/bundle')})
        try:
            mapping=json.loads(command([ruby,'-rjson','-rbundler','-e',
                'puts JSON.generate({bundle_path: Bundler.bundle_path.to_s, app_cache: Bundler.app_cache.to_s, bundler_version: Bundler::VERSION, cache_files: Dir.children(Bundler.app_cache).grep(/\\.gem\\z/).sort})']))
            pending['formula_test_bundle_paths']=mapping
            (out/'pending.json').write_text(json.dumps(pending,indent=2)+'\n')
            checked_bundle_mapping(mapping,gem_home,gem_cache,context['formula_test_gems']['archives'])
            command([ruby,bundle,'install','--local'])
            command([ruby,bundle,'check'])
        finally:
            env.clear()
            env.update(saved_env)
        pending['formula_test_dependency_preparation']={'classification':'ACTUAL_UNPRIVILEGED_SANDBOXED_LOCAL_BUNDLE',
                    'archive_count':len(context['formula_test_gems']['archives']),'ruby_api':api,
                    'gemfile_sha256':context['formula_test_gems']['gemfile_sha256'],
                    'lock_sha256':context['formula_test_gems']['lock_sha256']}
        (out/'pending.json').write_text(json.dumps(pending,indent=2)+'\n')
    command([brew, 'test', full_formula])
    if context:
        core_fact=json.loads(command([brew,'ruby','-e',
            "require 'formula'; require 'json'; require 'digest'; core=CoreTap.instance; names=core.formula_names.sort; "
            "puts JSON.generate({path:core.path.to_s, real_path:core.path.realpath.to_s, uid:Process.uid, "
            "count:names.length, names_sha256:Digest::SHA256.hexdigest(JSON.generate(names))})"]))
        pending['core_name_lookup']=core_fact
        (out/'pending.json').write_text(json.dumps(pending,indent=2)+'\n')
        assert set(core_fact)=={'path','real_path','uid','count','names_sha256'}
        assert core_fact['path']==str(prefix/'Library/Taps/homebrew/homebrew-core')
        assert core_fact['real_path']==str(ROOT.parent/'core-source') and core_fact['uid']==os.getuid()
        assert core_fact['count']==CORE_PIN['formula_count'] and core_fact['names_sha256']==CORE_PIN['formula_names_sha256']
    command([brew, 'uninstall', '--formula', full_formula])
    keg = None  # The successful owned uninstall must have removed this exact keg.
    assert not exists(rack) and not exists(prefix/'bin/anv') and not exists(prefix/'opt/anv-development')
    assert command([brew, 'list', '--formula', '--versions']) == before
    command([brew, 'untap', full_tap])
    tap = None  # Reached only after successful removal of our checked local tap.
    assert not exists(created_tap)
    if exists(namespace):
        assert not namespace.is_symlink() and identity(namespace) == namespace_identity and not list(namespace.iterdir())
        namespace.rmdir()
    for name, raw in originals.items():
        p = retained/name
        s = p.stat()
        assert p.read_bytes() == raw and (s.st_dev, s.st_ino, s.st_mode, s.st_mtime_ns) == original_metadata[name]
    result = {'classification': 'ACTUAL_NATIVE_LOCAL_HOMEBREW_COMPONENT_ONLY',
              'source_commit': source, 'architecture': arch, 'binary_sha256': binary_sha,
              'native_core_report_sha256': sha(native/'native-core.json'),
              'native_runner_observations': observed, 'homebrew_version_stdout': brew_version,
              'homebrew_config_stdout': brew_config,
              'trusted_homebrew_entrypoint_sha256': brew_sha,
              'archive_sha256': package_sha, 'formula_sha256': formula_sha,
              'same_archive_bytes_twice': True, 'network_positive_and_sandbox_denial': True,
              'ipv4_ipv6_positives_and_denials': True, 'private_temp_unix_ipc_only_verified': True,
              'all_brew_commands_network_sandboxed': True, 'exact_installed_binary_version_and_brew_test': True,
              'custom_prefix_non_admin_context': context,
              'owned_keg_and_tap_removed': True, 'prior_formulas_unchanged': True, 'synthetic_originals_retained': True,
              'commands': commands, 'builder_sha256': sha(ROOT/'packaging/build_homebrew.py'),
              'driver_sha256': sha(Path(__file__)), 'full_product_completion': False, 'publication_authorized': False}
    build_homebrew.write_new(out/'homebrew-package.json', (json.dumps(result, indent=2)+'\n').encode())
    print('Native local Homebrew install/test/remove component PASS; full product remains BLOCKED')


if __name__ == '__main__':
    main()
