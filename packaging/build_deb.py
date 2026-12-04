"""Build an offline Debian development candidate; no install or publication.

The caller supplies a separately verified binary digest and source revision.
ELF header checks are not native execution or full-product qualification.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = '0.1.0~rc.1'
PACKAGE = 'anv-development'
LIMIT = 64 << 20
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0', 'TZ': 'UTC'}


def contents(raw, expected, architecture, source_commit):
    record = {'classification': 'DEVELOPMENT_CANDIDATE_NOT_RELEASE',
              'binary_sha256': expected, 'architecture': architecture,
              'source_commit_producer_claim': source_commit,
              'native_execution_verified_by_this_builder': False,
              'full_product_completion': False, 'publication_authorized': False}
    doc = f'usr/share/doc/{PACKAGE}/'
    return {'usr/bin/anv': (raw, 0o755),
            doc+'copyright': ((ROOT / 'LICENSE').read_bytes(), 0o644),
            doc+'THIRD_PARTY_NOTICES.md': ((ROOT / 'THIRD_PARTY_NOTICES.md').read_bytes(), 0o644),
            doc+'DEVELOPMENT_CANDIDATE.json': ((json.dumps(record, indent=2)+'\n').encode(), 0o644)}


def control_bytes(architecture):
    return (f'Package: {PACKAGE}\nVersion: {VERSION}\nArchitecture: {architecture}\n'
            'Maintainer: ANV contributors\nSection: devel\nPriority: optional\n'
            'Conflicts: anv\n'
            'Description: ANV offline development candidate (full product incomplete)\n'
            ' Local credential isolation and reviewed coding workflow components.\n'
            ' Unsupported platforms and online integrations remain blocked.\n').encode()


def inspect(package, files, architecture):
    """Check exact generated archive inventory before publication/fixture install.

    This is a trusted-tool packaging check, not an untrusted package installer.
    No archive is extracted and no package code is executed.
    """
    expected_data = {'.': (None, 0o755)}
    for name, value in files.items():
        expected_data['./'+name] = value
        for parent in Path(name).parents:
            if str(parent) != '.':
                expected_data['./'+parent.as_posix()] = (None, 0o755)
    for flag, expected in [('--ctrl-tarfile', {'.': (None, 0o755),
                                            './control': (control_bytes(architecture), 0o644)}),
                           ('--fsys-tarfile', expected_data)]:
        result = subprocess.run(['/usr/bin/dpkg-deb', flag, str(package)], check=True,
                                capture_output=True, timeout=120, env=ENV)
        if len(result.stdout) > 2 * LIMIT:
            raise ValueError('Archive size bound')
        seen = set()
        with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:') as archive:
            for member in archive:
                if member.name not in expected or member.name in seen:
                    raise ValueError('Unexpected or repeated package entry')
                seen.add(member.name)
                raw, mode = expected[member.name]
                if (member.uid, member.gid, member.mtime, member.mode) != (0, 0, 0, mode):
                    raise ValueError('Unexpected package ownership/mode/time')
                if member.pax_headers or member.sparse is not None:
                    raise ValueError('Unexpected package archive extension')
                if raw is None:
                    if member.type != tarfile.DIRTYPE or member.size != 0:
                        raise ValueError('Expected package directory')
                elif member.type != tarfile.REGTYPE or member.size != len(raw):
                    raise ValueError('Expected regular package file')
                elif archive.extractfile(member).read(len(raw)+1) != raw:
                    raise ValueError('Package bytes changed')
        if seen != set(expected):
            raise ValueError('Missing package entry')


def build(binary, expected, architecture, source_commit, output):
    if architecture not in ('amd64', 'arm64') or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('Explicit architecture and canonical SHA256 required')
    if not re.fullmatch('[0-9a-f]{40}', source_commit):
        raise ValueError('Canonical source commit required')
    binary, output = Path(binary), Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError('Output already exists')
    if not output.parent.is_dir() or output.parent.is_symlink():
        raise ValueError('Existing trusted output directory required')
    fd = os.open(binary, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 64 <= before.st_size <= LIMIT:
            raise ValueError('Bounded regular native binary required')
        raw = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Binary changed while reading')
    if len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Binary checksum mismatch')
    machine = {'amd64': 62, 'arm64': 183}[architecture]
    if (raw[:7] != b'\x7fELF\x02\x01\x01' or int.from_bytes(raw[16:18], 'little') not in (2, 3)
            or int.from_bytes(raw[18:20], 'little') != machine):
        raise ValueError('Matching ELF64 Linux candidate required')
    files = contents(raw, expected, architecture, source_commit)
    with tempfile.TemporaryDirectory(prefix='anv-deb-build-') as temporary:
        base = Path(temporary)
        tree = base / 'root'
        control = tree / 'DEBIAN'
        control.mkdir(parents=True, mode=0o755)
        (control / 'control').write_bytes(control_bytes(architecture))
        for name, (data, mode) in files.items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        for path in sorted(tree.rglob('*')) + [tree]:
            path.chmod(0o755 if path.is_dir() else (0o755 if path == tree / 'usr/bin/anv' else 0o644))
            os.utime(path, ns=(0, 0))
        package = base / 'candidate.deb'
        subprocess.run(['/usr/bin/dpkg-deb', '--root-owner-group', '--uniform-compression',
                        '-Zgzip', '-z9', '--build', str(tree), str(package)],
                       check=True, env=ENV, capture_output=True, timeout=120)
        inspect(package, files, architecture)
        payload = package.read_bytes()
        if not payload or len(payload) > LIMIT:
            raise ValueError('Package size bound')
        # Exclusive publication: a failed write/sync may retain this new file;
        # it is never evidence of a completed build and is never overwritten.
        out_fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        with os.fdopen(out_fd, 'wb') as target:
            if target.write(payload) != len(payload):
                raise OSError('Short package write')
            target.flush()
            os.fsync(target.fileno())
    return hashlib.sha256(payload).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('expected_sha256')
    parser.add_argument('architecture', choices=['amd64', 'arm64'])
    parser.add_argument('source_commit')
    parser.add_argument('new_output')
    args = parser.parse_args()
    digest = build(args.binary, args.expected_sha256, args.architecture, args.source_commit, args.new_output)
    print(digest+'  '+args.new_output)
    print('Development candidate only; nothing installed or published.')


if __name__ == '__main__':
    main()
