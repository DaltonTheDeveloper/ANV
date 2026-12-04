"""Assemble six actual native development candidates without publishing.

Input: directories native-core-OS-ARCH produced by native CI. This validates
checksums/provenance consistency; the mandatory full-product gate stays separate.
"""
import argparse
import hashlib
import gzip
import io
import json
import pathlib
import shutil
import subprocess
import tarfile


def verify_source(path, commit, repo=None):
    import re
    assert re.fullmatch('[0-9a-f]{40}', commit), 'canonical commit required'
    assert subprocess.check_output(['git', 'cat-file', '-t', commit], cwd=repo).strip() == b'commit', 'commit object required'
    expected = {'anv-source/ANV-SOURCE-COMMIT': (0o644, None)}
    for row in filter(None, subprocess.check_output(['git', 'ls-tree', '-rz', '--full-tree', commit], cwd=repo).split(b'\0')):
        metadata, name = row.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        assert kind == b'blob' and mode in (b'100644', b'100755')
        name = 'anv-source/'+name.decode('utf-8')
        assert name not in expected
        expected[name] = (int(mode, 8) & 0o777, oid)
    assert path.stat().st_size <= 256 << 20, 'compressed source bound'
    with gzip.open(path, 'rb') as compressed:
        data = compressed.read((256 << 20)+1)
    assert len(data) <= 256 << 20
    directories = {'anv-source'}
    for name in expected:
        parent = pathlib.PurePosixPath(name).parent
        while parent != pathlib.PurePosixPath('.'):
            directories.add(parent.as_posix())
            parent = parent.parent
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        for entry in archive:
            assert entry.name not in seen
            seen.add(entry.name)
            assert entry.uid == entry.gid == entry.mtime == 0 and entry.uname == entry.gname == ''
            assert set(entry.pax_headers) <= {'path'}, 'unsupported source extension'
            assert entry.sparse is None, 'regular source entry required'
            if entry.isdir():
                assert entry.name in directories and entry.mode == 0o755 and entry.size == 0
                continue
            assert entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and entry.sparse is None and entry.name in expected, 'regular source entry required'
            assert 0 <= entry.size <= 64 << 20, 'source entry bound'
            mode, oid = expected[entry.name]
            assert entry.mode == mode
            contents = archive.extractfile(entry).read((64 << 20)+1)
            assert len(contents) == entry.size
            if oid is None:
                assert contents == (commit+'\n').encode('ascii')
            else:
                actual = subprocess.check_output(['git', 'hash-object', '--stdin'], input=contents, cwd=repo).strip()
                assert actual == oid, 'source archive differs from exact committed Git blob: '+entry.name
        remaining = data[archive.offset:]
        assert len(data) % tarfile.RECORDSIZE == 0 and 2*tarfile.BLOCKSIZE <= len(remaining) < tarfile.RECORDSIZE+2*tarfile.BLOCKSIZE, 'source TAR end framing'
        assert not any(remaining), 'nonzero trailing source TAR content'
    assert seen == set(expected) | directories, 'source archive omitted or added entries'
    return hashlib.sha256(data).hexdigest()


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify candidate provenance')
    parser = argparse.ArgumentParser()
    parser.add_argument('input')
    parser.add_argument('output')
    args = parser.parse_args()
    source = pathlib.Path(args.input)
    output = pathlib.Path(args.output)
    assert not output.exists(), 'refusing existing output'
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    records, binaries = [], []
    source_tar_digest = None
    source_archive = None
    for system in ['linux', 'darwin', 'windows']:
        for arch in ['amd64', 'arm64']:
            directory = source / f'native-core-{system}-{arch}'
            report = json.loads((directory / 'native-core.json').read_text())
            assert report['source_commit'] == commit and report['target'] == f'{system}/{arch}'
            assert report['two_clean_native_builds_identical'] is True
            assert report['install_uninstall_and_tamper_refusal_verified'] is True
            assert report['migration_archive_lifecycle_and_signed_projection_verified'] is True
            assert report['multi_original_migration_lifecycle_and_union_projection_verified'] is True
            assert report['workspace_journal_native_storage_lease_and_cli_verified'] is True
            assert report['manual_reviewed_changes_native_cli_verified'] is True
            assert report['reviewed_workspace_cli_and_metadata_controls_verified'] is True
            assert report['owner_work_plan_native_cli_verified'] is True
            assert report['owner_work_plan_preflight_native_cli_verified'] is True
            assert report['owner_native_application_bundle_cli_verified'] is True
            assert report['remote_worker_transport_and_key_cli_components_verified'] is True
            assert report['remote_worker_explicit_profile_cli_component_verified'] is True
            assert any(c['argv'] == ['go', 'test', '-count=1', '-v', './...'] and c['exit_code'] == 0 for c in report['commands']), 'uncached native tests required'
            observed = report['runner_observations']
            assert observed['system'] == system and observed['architecture'] == arch
            assert observed['execution_method'] == 'native' and observed['translated'] is False
            assert all(c['exit_code'] == c['expected_exit_code'] for c in report['commands'])
            suffix = '.exe' if system == 'windows' else ''
            name = f'anv-{system}-{arch}{suffix}'
            first, second = directory / 'build-a', directory / 'build-b'
            assert (first / 'SOURCE_COMMIT').read_text().strip() == commit
            for item in first.iterdir():
                assert item.is_file() and not item.is_symlink()
                assert item.read_bytes() == (second / item.name).read_bytes(), 'repeated build changed'
            for line in (first / 'SHA256SUMS').read_text().splitlines():
                expected, filename = line.split(None, 1)
                assert pathlib.PurePosixPath(filename).name == filename
                assert hashlib.sha256((first / filename).read_bytes()).hexdigest() == expected
            candidate = first / name
            digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
            assert digest == report['candidate_sha256'] == hashlib.sha256((directory / ('anv'+suffix)).read_bytes()).hexdigest()
            archive = first / 'anv-source.tar.gz'
            tar_digest = verify_source(archive, commit)
            if source_tar_digest is None:
                source_tar_digest, source_archive = tar_digest, archive
            assert source_tar_digest == tar_digest, 'native source archives contain different trees'
            crossfs = None
            if system == 'linux':
                crossfs_path = directory / 'migration-cross-filesystem.json'
                crossfs = json.loads(crossfs_path.read_text())
                assert crossfs['source_commit'] == commit and crossfs['binary_sha256'] == digest
                assert crossfs['source_checkout_clean'] is True
                assert crossfs['driver_sha256'] == hashlib.sha256(pathlib.Path('harness/migration_filesystems.py').read_bytes()).hexdigest()
                assert crossfs['different_filesystems_verified'] is True
                assert crossfs['original_bytes_identity_mode_mtime_preserved'] is True
                assert crossfs['real_kernel_write_failure_preserves_original_and_no_completion'] is True
            records.append({'target': report['target'], 'candidate_sha256': digest,
                            'runner_identity': report['runner_identity'], 'runner_observations': observed,
                            'toolchain': (first / 'TOOLCHAIN').read_text().strip(),
                            'profile': (first / 'BUILD_PROFILE').read_text(),
                            'source_tar_sha256': tar_digest,
                            'linux_cross_filesystem_verified': crossfs is not None,
                            'manual_reviewed_changes_native_cli_verified': True,
                            'multi_original_migration_lifecycle_and_union_projection_verified': True,
                            'reviewed_workspace_cli_and_metadata_controls_verified': True,
                            'owner_work_plan_native_cli_verified': True,
                            'owner_work_plan_preflight_native_cli_verified': True,
                            'owner_native_application_bundle_cli_verified': True, 'remote_worker_transport_and_key_cli_components_verified': True,
                            'remote_worker_explicit_profile_cli_component_verified': True,
                            'report_sha256': hashlib.sha256((directory / 'native-core.json').read_bytes()).hexdigest()})
            binaries.append((candidate, name))
    output.mkdir(parents=True)
    for candidate, name in binaries:
        shutil.copyfile(candidate, output / name)
        (output / name).chmod(0o755)
    for name in ['LICENSE', 'THIRD_PARTY_NOTICES.md']:
        shutil.copyfile(name, output / name)
    shutil.copyfile(source_archive, output / 'anv-source.tar.gz')
    (output / 'SOURCE_COMMIT').write_text(commit+'\n')
    (output / 'packaging').mkdir()
    for name in ['install.sh', 'uninstall.sh', 'Install-Anv.ps1', 'Uninstall-Anv.ps1', 'README.md']:
        shutil.copyfile(pathlib.Path('packaging') / name, output / 'packaging' / name)
    manifest = {'classification': 'DEVELOPMENT_NATIVE_CORE_ONLY', 'source_commit': commit,
                'full_product_completion': False, 'publication_authorized': False, 'targets': records}
    (output / 'NATIVE_PROVENANCE.json').write_text(json.dumps(manifest, indent=2)+'\n')
    files = sorted(p for p in output.rglob('*') if p.is_file())
    sums = ''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(output).as_posix()+'\n' for p in files)
    (output / 'SHA256SUMS').write_text(sums)
    print(sums, end='')
    print('Six native reproducible development candidates assembled; full-product gate still required. Nothing published.')


if __name__ == '__main__':
    main()
