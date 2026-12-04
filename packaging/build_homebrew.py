"""Offline, local-file macOS Homebrew DEVELOPMENT artifacts; no installation.

Supplied checksums/source labels and Mach-O headers do not attest native execution.
The generated formula names a local archive and is not a published tap/formula.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = '0.1.0-rc.1'
PREFIX = 'anv-development-'+VERSION
LIMIT = 64 << 20


def read_binary(binary, expected, architecture):
    if architecture not in ('amd64', 'arm64') or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('Explicit architecture/canonical SHA256 required')
    fd = os.open(binary, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 32 <= before.st_size <= LIMIT:
            raise ValueError('Bounded regular macOS binary required')
        raw = stream.read(LIMIT+1)
        after = os.fstat(stream.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Binary changed while reading')
    if len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Binary checksum mismatch')
    cpu = {'amd64': 0x01000007, 'arm64': 0x0100000c}[architecture]
    if raw[:4] != b'\xcf\xfa\xed\xfe' or int.from_bytes(raw[4:8], 'little') != cpu or int.from_bytes(raw[12:16], 'little') != 2:
        raise ValueError('Matching thin Mach-O64 executable header required')
    return raw


def contents(raw, expected, architecture, source):
    if not re.fullmatch('[0-9a-f]{40}', source):
        raise ValueError('Canonical source commit required')
    record = {'classification': 'DEVELOPMENT_CANDIDATE_NOT_RELEASE',
              'source_commit_producer_claim': source, 'binary_sha256': expected,
              'platform': 'darwin/'+architecture, 'native_execution_verified_by_this_builder': False,
              'full_product_completion': False, 'publication_authorized': False}
    return {'anv': (raw, 0o755), 'LICENSE': ((ROOT/'LICENSE').read_bytes(), 0o644),
            'THIRD_PARTY_NOTICES.md': ((ROOT/'THIRD_PARTY_NOTICES.md').read_bytes(), 0o644),
            'DEVELOPMENT_CANDIDATE.json': ((json.dumps(record, indent=2)+'\n').encode(), 0o644)}


def archive_bytes(files):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, filename='', mode='wb', mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            root = tarfile.TarInfo(PREFIX)
            root.type, root.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(root)
            for name, (raw, mode) in sorted(files.items()):
                member = tarfile.TarInfo(PREFIX+'/'+name)
                member.size, member.mode = len(raw), mode
                archive.addfile(member, io.BytesIO(raw))
    result = output.getvalue()
    if len(result) > LIMIT:
        raise ValueError('Compressed package size bound')
    inspect(result, files)
    return result


def inspect(raw, files):
    if not raw or len(raw) > LIMIT:
        raise ValueError('Compressed package size bound')
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode='rb') as compressed:
        data = compressed.read(2*LIMIT+1)
        if len(data) > 2*LIMIT or compressed.read(1):
            raise ValueError('Expanded package size bound')
    expected = {PREFIX: (None, 0o755)} | {PREFIX+'/'+k: v for k, v in files.items()}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for member in archive:
            if member.name not in expected or member.name in seen:
                raise ValueError('Unexpected/repeated package entry')
            seen.add(member.name)
            contents_, mode = expected[member.name]
            if (member.uid, member.gid, member.mtime, member.mode, member.uname, member.gname) != (0, 0, 0, mode, '', ''):
                raise ValueError('Package ownership/mode/time changed')
            if member.pax_headers or member.sparse is not None:
                raise ValueError('Unexpected archive extension')
            if contents_ is None:
                if member.type != tarfile.DIRTYPE or member.size != 0:
                    raise ValueError('Expected directory')
            elif member.type != tarfile.REGTYPE or member.size != len(contents_):
                raise ValueError('Expected regular package file')
            elif archive.extractfile(member).read(len(contents_)+1) != contents_:
                raise ValueError('Package bytes changed')
    if seen != set(expected):
        raise ValueError('Missing package entry')


def formula(archive, checksum, architecture):
    if architecture not in ('amd64', 'arm64') or not re.fullmatch('[0-9a-f]{64}', checksum):
        raise ValueError('Formula checksum/architecture required')
    # as_uri percent-encodes quotes, braces and control characters. The URI is
    # additionally enclosed in a non-interpolating Ruby literal. No caller Ruby.
    uri = Path(archive).absolute().as_uri()
    if any(c in uri for c in "'\\\r\n"):
        raise ValueError('Unrepresentable local archive URI')
    cpu = 'x86_64' if architecture == 'amd64' else 'arm64'
    header = ("# Local DEVELOPMENT formula only; nothing published.\n"
              "class AnvDevelopment < Formula\n"
              "  desc 'ANV development candidate; full product incomplete'\n"
              "  homepage 'https://github.com/DaltonTheDeveloper/ANV'\n"
              f"  version '{VERSION}'\n  license 'MIT'\n"
              f"  url '{uri}'\n  sha256 '{checksum}'\n"
              f"  depends_on :macos\n  depends_on arch: :{cpu}\n")
    return (header + '''  def install
    bin.install 'anv'
    doc.install 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'DEVELOPMENT_CANDIDATE.json'
  end
  test do
    assert_equal "anv 0.1.0-rc.1 (experimental; see RELEASE_GATE.json)\\n", shell_output("#{bin}/anv version")
  end
end
''').encode()


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, 'wb') as stream:
        if stream.write(raw) != len(raw):
            raise OSError('Short package write')
        stream.flush()
        os.fsync(stream.fileno())


def build(binary, expected, architecture, source, output):
    raw = read_binary(binary, expected, architecture)
    files = contents(raw, expected, architecture, source)
    package = archive_bytes(files)
    output = Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.is_symlink() or not output.parent.is_dir():
        raise ValueError('Fresh output under trusted existing parent required')
    output.mkdir(mode=0o755)
    name = output/f'anv-development-darwin-{architecture}.tar.gz'
    write_new(name, package)
    digest = hashlib.sha256(package).hexdigest()
    write_new(output/'anv-development.rb', formula(name, digest, architecture))
    return digest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('expected_sha256')
    parser.add_argument('architecture', choices=['amd64', 'arm64'])
    parser.add_argument('source_commit')
    parser.add_argument('new_output_directory')
    args = parser.parse_args()
    print(build(args.binary, args.expected_sha256, args.architecture, args.source_commit, args.new_output_directory))
    print('Local development archive/formula only; nothing installed or published.')
