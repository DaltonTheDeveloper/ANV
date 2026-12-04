"""Create a deterministic archive of exact committed blobs, not working copies.

Native Git tar writers/configuration can differ. Read the committed tree directly
and explicitly fix all tar/gzip metadata. Never normalize file contents or follow
links. Unsupported source object types refuse rather than disappearing.
"""
import argparse
import gzip
import io
import pathlib
import subprocess
import tarfile


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify source packaging')
    parser = argparse.ArgumentParser()
    parser.add_argument('output')
    args = parser.parse_args()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD']).strip()
    entries = subprocess.check_output(['git', 'ls-tree', '-rz', '--full-tree', 'HEAD']).split(b'\0')
    files = [('ANV-SOURCE-COMMIT', 0o644, commit+b'\n')]
    total = 0
    for entry in filter(None, entries):
        metadata, raw_name = entry.split(b'\t', 1)
        mode, kind, object_id = metadata.split()
        name = raw_name.decode('utf-8')
        parts = name.split('/')
        if kind != b'blob' or mode not in (b'100644', b'100755') or any(p in ('', '.', '..') for p in parts) or name == 'ANV-SOURCE-COMMIT':
            raise RuntimeError('Unsupported source entry')
        data = subprocess.check_output(['git', 'cat-file', 'blob', object_id.decode('ascii')])
        total += len(data)
        if len(files) >= 10000 or len(data) > 64 << 20 or total > 256 << 20:
            raise RuntimeError('Source archive size limit exceeded')
        files.append((name, 0o755 if mode == b'100755' else 0o644, data))
    directory_names = {'anv-source'}
    for name, _, _ in files:
        parent = pathlib.PurePosixPath('anv-source', name).parent
        while parent != pathlib.PurePosixPath('.'):
            directory_names.add(parent.as_posix())
            parent = parent.parent
    with open(args.output, 'xb') as destination:
        with gzip.GzipFile(filename='', mode='wb', fileobj=destination, mtime=0, compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
                for name in sorted(directory_names):
                    info = tarfile.TarInfo(name)
                    info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
                    archive.addfile(info)
                for name, mode, data in sorted(files):
                    info = tarfile.TarInfo('anv-source/'+name)
                    info.mode, info.size, info.mtime = mode, len(data), 0
                    archive.addfile(info, io.BytesIO(data))


if __name__ == '__main__':
    main()
