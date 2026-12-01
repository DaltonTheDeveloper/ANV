"""Synthetic actual cross-filesystem migration; no container/online gate claim.

Usage: python3 harness/migration_filesystems.py BINARY SOURCE_PARENT PRIVATE_PARENT LOG
Parents must be existing owner-controlled directories on DIFFERENT filesystems.
Optional --with-fsize-failure exercises a real Unix kernel write failure, not
physical disk exhaustion or an exhaustive power-loss/sync-fault simulation.
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import signal
import subprocess
import tempfile


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify acceptance')
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('source_parent')
    parser.add_argument('private_parent')
    parser.add_argument('log')
    parser.add_argument('--with-fsize-failure', action='store_true')
    args = parser.parse_args()
    binary = pathlib.Path(args.binary).resolve(strict=True)
    result = {'scope': 'actual cross-filesystem migration only; full native/backend/online gates pending',
              'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'source_checkout_clean': not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal']),
              'driver_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'host': {'system': platform.system(), 'machine': platform.machine(), 'kernel': platform.release()},
              'commands': []}
    key = os.urandom(32)
    def call(argv, expected=0, preexec_fn=None):
        p = subprocess.run([str(binary), *map(str, argv)], input=key, capture_output=True, preexec_fn=preexec_fn)
        result['commands'].append({'argv': list(map(str, argv)), 'exit_code': p.returncode,
                                   'stdout': p.stdout.decode(errors='replace'), 'stderr': p.stderr.decode(errors='replace')})
        if p.returncode != expected:
            raise RuntimeError(result['commands'][-1])
        return p.stdout
    with tempfile.TemporaryDirectory(prefix='anv-migration-source-', dir=args.source_parent) as source_tmp, tempfile.TemporaryDirectory(prefix='anv-migration-private-', dir=args.private_parent) as private_tmp:
        source, private = pathlib.Path(source_tmp), pathlib.Path(private_tmp)
        source_dev, private_dev = source.stat().st_dev, private.stat().st_dev
        if source_dev == private_dev:
            raise RuntimeError('External prerequisite: supply two actually different filesystems')
        raw = b'\xef\xbb\xbf# exact synthetic original\r\nexport A="synthetic\\nmultiline"\r\n'
        original = source / 'config.env'
        original.write_bytes(raw)
        original.chmod(0o600)
        before = original.stat()
        owner = private / 'owner'
        call(['migrate', source, 'config.env', owner, source / '.anv'])
        call(['doctor', owner])
        if original.read_bytes() != raw or original.stat().st_ino != before.st_ino or original.stat().st_mtime_ns != before.st_mtime_ns or original.stat().st_mode != before.st_mode:
            raise RuntimeError('Original changed')
        if (source / '.anv').read_bytes() != b'A=anv://A\n':
            raise RuntimeError('References not inert')
        # Actual file remains readable to the trusted owner; projection must
        # refuse even an unhidden imported name before creating output.
        call(['project-stage', owner, source, private / 'refused-original', 'config.env'], expected=1)
        if (private / 'refused-original').exists():
            raise RuntimeError('Refused projection created output')
        result.update({'source_device': source_dev, 'private_device': private_dev,
                       'different_filesystems_verified': True, 'original_bytes_identity_mode_mtime_preserved': True,
                       'readable_original_projection_refused': True})
        if args.with_fsize_failure:
            import resource
            def fail_writes():
                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
            target = private / 'failed-owner'
            call(['migrate', source, 'config.env', target, source / 'failed.anv'], expected=1, preexec_fn=fail_writes)
            if original.read_bytes() != raw or original.stat().st_ino != before.st_ino or (source / 'failed.anv').exists() or (target / 'migration.complete').exists():
                raise RuntimeError('Write failure damaged original or published completion')
            result['real_kernel_write_failure_preserves_original_and_no_completion'] = True
    log = pathlib.Path(args.log)
    with log.open('x', encoding='utf-8') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print('Actual different-filesystem migration PASS; full product gates remain pending')


if __name__ == '__main__':
    main()
