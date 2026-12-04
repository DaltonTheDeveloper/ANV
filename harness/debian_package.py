"""Actual Linux native development-package fixture; never the host dpkg root.

Requires a completed source-matched native-core directory and explicit root
fixture opt-in. All package state is retained outside the checkout on failure.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
DPKG_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
sys.path.insert(0, str(ROOT / 'packaging'))
import build_deb


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if not __debug__:
        raise RuntimeError('Optimized validation refused')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native_directory')
    parser.add_argument('output')
    parser.add_argument('--install-fixture', action='store_true', required=True)
    args = parser.parse_args()
    assert platform.system() == 'Linux'
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine().lower()]
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)
    native = Path(args.native_directory).resolve()
    report = json.loads((native / 'native-core.json').read_bytes())
    assert report['source_commit'] == source and report['target'] == 'linux/'+arch
    observed = report['runner_observations']
    assert observed['system'] == 'linux' and observed['architecture'] == arch
    assert observed['execution_method'] == 'native' and observed['translated'] is False
    assert report['two_clean_native_builds_identical'] is True
    binary = native / f'build-a/anv-linux-{arch}'
    digest = sha(binary)
    assert digest == report['candidate_sha256'] == sha(native / f'build-b/anv-linux-{arch}')
    assert digest == sha(native / 'anv')
    for build in ('build-a', 'build-b'):
        assert (native / build / 'SOURCE_COMMIT').read_text().strip() == source
    output = Path(args.output).resolve()
    assert not output.is_relative_to(ROOT), 'Evidence must stay outside checkout'
    output.mkdir(mode=0o755, exist_ok=False)
    fixture = Path(tempfile.mkdtemp(prefix='anv-deb-install-'))
    installation = fixture / 'root'
    installation.mkdir(mode=0o755)
    (installation / 'var/lib/dpkg').mkdir(parents=True)
    (installation / 'var/lib/dpkg/status').write_bytes(b'')
    retained = installation / 'home/synthetic-owner'
    retained.mkdir(parents=True)
    originals = {'.env': b'API_KEY=synthetic-retained-package-control\n',
                 'vault.bin': b'synthetic-retained-encrypted-vault-control\n',
                 'unrelated.txt': b'synthetic-unrelated-control\n'}
    for name, raw in originals.items():
        (retained / name).write_bytes(raw)
    identities = {name: (p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_mode)
                  for name in originals for p in [retained / name]}
    # This remains qualification-false even if a later step is interrupted.
    (output / 'pending.json').write_text(json.dumps({
        'classification': 'PENDING_SYNTHETIC_DEBIAN_FIXTURE', 'source_commit': source,
        'retained_fixture_root': str(fixture), 'full_product_completion': False}, indent=2)+'\n')
    first, second = output / 'build-a.deb', output / 'build-b.deb'
    a = build_deb.build(binary, digest, arch, source, first)
    b = build_deb.build(binary, digest, arch, source, second)
    assert a == b == sha(first) == sha(second), 'Repeated package bytes changed'
    build_deb.inspect(first, build_deb.contents(binary.read_bytes(), digest, arch, source), arch)
    commands = []
    (output / 'commands.jsonl').touch(exist_ok=False)
    root_identity = (installation.stat().st_dev, installation.stat().st_ino)
    def command(argv, privileged=False):
        assert installation.is_dir() and not installation.is_symlink()
        assert (installation.stat().st_dev, installation.stat().st_ino) == root_identity
        assert installation != Path('/') and installation.parent == fixture
        assert a == sha(first) == sha(second), 'Package changed before operation'
        actual = (['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+DPKG_PATH,
                   'LC_ALL=C'] if privileged else []) + [str(x) for x in argv]
        run = subprocess.run(actual, cwd=fixture, env=build_deb.ENV,
                             capture_output=True, timeout=120)
        assert len(run.stdout) <= 1 << 20 and len(run.stderr) <= 1 << 20
        commands.append({'argv': actual, 'exit_code': run.returncode,
                         'stdout': run.stdout.decode('utf-8', 'strict'),
                         'stderr': run.stderr.decode('utf-8', 'strict')})
        with (output / 'commands.jsonl').open('a') as stream:
            stream.write(json.dumps(commands[-1])+'\n')
            stream.flush()
            os.fsync(stream.fileno())
        assert run.returncode == 0, 'Package fixture command failed; retain root and outputs'
        return run.stdout
    dpkg = ['/usr/bin/dpkg', '--root='+str(installation),
            '--admindir='+str(installation / 'var/lib/dpkg'),
            '--log='+str(fixture / 'dpkg.log'), '--no-triggers']
    command(dpkg + ['--install', first], privileged=True)
    installed = installation / 'usr/bin/anv'
    assert sha(installed) == digest and installed.stat().st_mode & 0o7777 == 0o755
    assert installed.stat().st_uid == installed.stat().st_gid == 0
    version = command([installed, 'version'])
    assert version == b'anv 0.1.0-rc.1 (experimental; see RELEASE_GATE.json)\n'
    query = ['/usr/bin/dpkg-query', '--admindir='+str(installation / 'var/lib/dpkg'),
             '--show', '--showformat=${Package} ${Version} ${Architecture} ${Status}\n', build_deb.PACKAGE]
    assert command(query) == f'{build_deb.PACKAGE} {build_deb.VERSION} {arch} install ok installed\n'.encode()
    command(dpkg + ['--purge', build_deb.PACKAGE], privileged=True)
    assert not installed.exists() and not (installation / f'usr/share/doc/{build_deb.PACKAGE}').exists()
    for name, raw in originals.items():
        p = retained / name
        assert p.read_bytes() == raw
        assert (p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_mode) == identities[name]
    result = {'classification': 'ACTUAL_NATIVE_ISOLATED_ROOT_DEBIAN_COMPONENT_ONLY',
              'source_commit': source, 'architecture': arch, 'candidate_sha256': digest,
              'package_sha256': a, 'repeated_packages_identical': True,
              'closed_payload_no_hooks': True, 'native_installed_version': True,
              'dedicated_root_install_query_purge': True, 'synthetic_originals_retained': True,
              'retained_fixture_root': str(fixture), 'commands': commands,
              'builder_sha256': sha(ROOT / 'packaging/build_deb.py'),
              'driver_sha256': sha(Path(__file__)),
              'full_product_completion': False, 'publication_authorized': False}
    with (output / 'debian-package.json').open('x') as stream:
        stream.write(json.dumps(result, indent=2)+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    print('Native isolated Debian install/query/version/purge component PASS; full product remains BLOCKED')


if __name__ == '__main__':
    main()
