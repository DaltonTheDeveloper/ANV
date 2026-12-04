"""Prepare public pinned image inputs; never build/pull/run an agent or read auth.

Network acquisition requires --fetch. --archive verifies an already downloaded
official package. Docker builds use the generated context with --network=none.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
ARCHIVE_LIMIT = 256 << 20
MEMBER_LIMIT = 384 << 20
SELECTED = ('bin/codex', 'bin/codex-code-mode-host', 'codex-resources/bwrap',
            'codex-path/rg', 'codex-package.json')


def digest_file(path, algorithm='sha256'):
    digest = hashlib.new(algorithm)
    with path.open('rb') as stream:
        while part := stream.read(1 << 20):
            digest.update(part)
    return digest.digest()


def verified_snapshot(source, destination, expected):
    """Pin the exact regular stream before hashing or parsing archive members."""
    fd = os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 1 <= before.st_size <= ARCHIVE_LIMIT:
            raise ValueError('Bounded regular package required')
        digest = hashlib.sha512()
        total = 0
        with destination.open('xb') as output:
            while part := os.read(fd,min(1<<20,ARCHIVE_LIMIT+1-total)):
                total += len(part)
                if total>ARCHIVE_LIMIT:
                    raise ValueError('Package exceeded archive bound')
                digest.update(part)
                output.write(part)
        after = os.fstat(fd)
        fields = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if fields(before)!=fields(after) or total!=before.st_size or base64.b64encode(digest.digest()).decode()!=expected:
            raise ValueError('Official package integrity changed or mismatched')
    finally:
        os.close(fd)


def prepare(architecture, output, archive=None, fetch=False):
    if not __debug__:
        raise ValueError('Optimized input validation refused')
    lock_raw = (HERE/'codex.lock.json').read_bytes()
    lock = json.loads(lock_raw)
    if architecture not in lock['packages'] or (archive is None) == (not fetch):
        raise ValueError('Choose one explicit archive or --fetch')
    output = Path(output).absolute()
    if os.path.lexists(output) or output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError('Fresh context under an existing trusted parent required')
    pin = lock['packages'][architecture]
    with tempfile.TemporaryDirectory(prefix='anv-public-codex-download-') as temporary:
        package = Path(archive) if archive else Path(temporary)/'codex.tgz'
        if fetch:
            with urllib.request.urlopen(pin['url'], timeout=45) as response, package.open('xb') as stream:
                total = 0
                while part := response.read(1 << 20):
                    total += len(part)
                    if total > ARCHIVE_LIMIT:
                        raise ValueError('Official package exceeds archive bound')
                    stream.write(part)
        snapshot = Path(temporary)/'verified.tgz'
        verified_snapshot(package,snapshot,pin['sha512'])
        package = snapshot
        output.mkdir(mode=0o755)
        selected = {'package/vendor/'+pin['target']+'/'+name: name for name in SELECTED}
        selected.update({'package/package.json': 'package.json', 'package/README.md': 'README.upstream.md'})
        manifest = {}
        with tarfile.open(package, 'r:gz') as source:
            seen = set()
            for member in source:
                if member.name not in selected:
                    continue
                if member.name in seen or not member.isfile() or member.size > MEMBER_LIMIT:
                    raise ValueError('Unsafe selected official member')
                seen.add(member.name)
                relative = selected[member.name]
                target = output/'vendor'/pin['target']/relative if member.name.startswith('package/vendor/') else output/relative
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                digest = hashlib.sha256()
                total = 0
                with source.extractfile(member) as reader, target.open('xb') as writer:
                    while part := reader.read(1 << 20):
                        total += len(part)
                        if total > member.size:
                            raise ValueError('Selected member exceeded declared size')
                        digest.update(part)
                        writer.write(part)
                if total != member.size:
                    raise ValueError('Incomplete selected member')
                target.chmod(0o555 if relative in SELECTED[:-1] else 0o444)
                manifest[str(target.relative_to(output))] = {'bytes': total, 'sha256': digest.hexdigest()}
            if seen != set(selected):
                raise ValueError('Required native Codex members absent')
        for name in ['anv-codex-agent', 'anv-codex-agent-pty', 'anv-codex-tui-bootstrap', 'anv-online-verify', 'anv_codex_terminal.py']:
            target = output/name
            shutil.copyfile(HERE/name, target)
            target.chmod(0o555)
            manifest[name] = {'bytes': target.stat().st_size, 'sha256': digest_file(target).hex()}
        codex = '/opt/codex/vendor/'+pin['target']+'/bin/codex'
        rg = '/opt/codex/vendor/'+pin['target']+'/codex-path/rg'
        dockerfile = f'''# Public owner-built dependency image; no auth or application source.
FROM {lock['python_base']} AS runtime
FROM scratch
COPY --from=runtime / /
COPY vendor /opt/codex/vendor
COPY package.json /opt/codex/package.json
COPY README.upstream.md /opt/codex/README.upstream.md
COPY anv-codex-agent /usr/local/libexec/anv-codex-agent
COPY anv-codex-agent-pty /usr/local/libexec/anv-codex-agent-pty
COPY anv-codex-tui-bootstrap /usr/local/libexec/anv-codex-tui-bootstrap
COPY anv_codex_terminal.py /usr/local/libexec/anv_codex_terminal.py
COPY anv-online-verify /usr/local/libexec/anv-online-verify
RUN ["/bin/ln", "-s", "{codex}", "/usr/local/bin/codex"]
RUN ["/bin/ln", "-s", "{rg}", "/usr/local/bin/rg"]
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
USER 65534:65534
WORKDIR /work
'''
        (output/'Dockerfile').write_text(dockerfile)
        record = {'kind': 'anv-owner-built-codex-context-1', 'architecture': architecture,
                  'codex_version': lock['codex_version'], 'upstream_package_sha256': digest_file(package).hex(),
                  'dependency_lock_sha256': hashlib.sha256(lock_raw).hexdigest(),
                  'python_base': lock['python_base'], 'files': manifest,
                  'codex_inner_sandbox_mode': 'danger-full-access',
                  'verified_anv_outer_sandbox_required': True,
                  'contains_auth_or_project_source': False, 'native_execution_verified': False,
                  'full_product_completion': False, 'publication_authorized': False}
        (output/'context.json').write_text(json.dumps(record, indent=2)+'\n')
        return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('architecture', choices=['amd64', 'arm64'])
    parser.add_argument('output')
    acquisition = parser.add_mutually_exclusive_group(required=True)
    acquisition.add_argument('--archive')
    acquisition.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    record = prepare(args.architecture, args.output, args.archive, args.fetch)
    print('Prepared pinned official Codex '+record['codex_version']+' public image context; build and acceptance remain separate')


if __name__ == '__main__':
    main()
