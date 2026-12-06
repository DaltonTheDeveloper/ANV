"""Real private-file controls for unqualified, read-only failure diagnostics."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import remote_diagnostics as diagnostics


@unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor fixture')
class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='anv-diagnostic-controls-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root/'state'
        self.state.mkdir(mode=0o700)
        self.private = self.root/'private'
        self.private.mkdir(mode=0o700)
        self.stats = self.private/'stats.json'
        self.child = self.state/('remote-'+'1'*32)
        self.child.mkdir(mode=0o700)
        self.name = '2'*32+'.podman-v2.000.json'
        self.binary = '3'*64
        self.state_identity = (self.state.stat().st_dev, self.state.stat().st_ino)
        self.private_identity = (self.private.stat().st_dev, self.private.stat().st_ino)

    def write(self, path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    def observe(self):
        return diagnostics.snapshot(self.state, self.stats, self.binary, self.state_identity, self.private_identity)

    def test_known_kind_only_read_only_and_never_authority(self):
        native = self.child/self.name
        raw = b'{"kind":"exec-start-begin","private_ignored":"synthetic-never-copy"}'
        self.write(native, raw)
        before = native.stat()
        value = self.observe()
        self.assertEqual(value['files'][0]['kind_hint_only'], 'exec-start-begin')
        self.assertFalse(value['qualification_pass'])
        self.assertFalse(value['quiescence_proven'])
        self.assertFalse(value['action_authority'])
        self.assertNotIn('synthetic-never-copy', json.dumps(value))
        self.assertEqual(native.read_bytes(), raw)
        self.assertEqual((native.stat().st_ino, native.stat().st_size, native.stat().st_mtime_ns),
                         (before.st_ino, before.st_size, before.st_mtime_ns))

    def test_unknown_names_aliases_fifo_oversize_and_private_modes_refuse(self):
        secret = self.root/'outside-key'
        self.write(secret, b'synthetic-outside-private-key')
        self.write(self.child/'transport.key', b'synthetic-unknown-key')
        for kind in ['symlink', 'hardlink', 'fifo', 'oversize', 'public']:
            path = self.child/self.name
            if kind == 'symlink':
                path.symlink_to(secret)
            elif kind == 'hardlink':
                os.link(secret, path)
            elif kind == 'fifo':
                os.mkfifo(path, 0o600)
            else:
                self.write(path, b'x'*(diagnostics.FILE_LIMIT+1) if kind == 'oversize' else b'{"kind":"done"}')
                if kind == 'public':
                    path.chmod(0o644)
            with self.subTest(kind=kind):
                value = self.observe()
                self.assertEqual(value['files'], [])
                self.assertGreater(value['refused_or_unavailable'], 0)
                self.assertNotIn('synthetic-', json.dumps(value))
            path.unlink()
        self.assertEqual(secret.read_bytes(), b'synthetic-outside-private-key')
        alias = self.root/'state-alias'
        alias.symlink_to(self.state, target_is_directory=True)
        self.assertEqual(diagnostics.snapshot(alias, self.stats, self.binary, self.state_identity, self.private_identity)['files'], [])
        original_state = self.root/'original-state'
        self.state.rename(original_state)
        self.state.mkdir(mode=0o700)
        self.assertEqual(self.observe()['files'], [])
        original_private = self.root/'original-private'
        self.private.rename(original_private)
        self.private.mkdir(mode=0o700)
        self.write(self.stats, b'{"kind":"synthetic-key-not-peer"}')
        self.assertIsNone(self.observe()['peer'])

    def test_closed_peer_schema_and_kind_allowlist(self):
        peer = {'classification': 'SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY',
                'binary_sha256': self.binary, 'connections': 1, 'authenticated': 1,
                'exec_accepted': 1, 'rejected_requests': 0, 'completed': 0, 'active': 1,
                'worker_exits': [], 'outcomes': [], 'full_product_completion': False}
        self.write(self.stats, json.dumps(peer).encode())
        self.assertEqual(self.observe()['peer'], peer)
        for change in [{'active': True}, {'binary_sha256': '4'*64},
                       {'raw_secret': 'synthetic-hidden'}, {'classification': 'synthetic-hidden'}]:
            self.write(self.stats, json.dumps(peer | change).encode())
            self.assertIsNone(self.observe()['peer'])
        self.write(self.child/self.name, b'{"kind":"synthetic-unrecognized-kind"}')
        value = self.observe()
        self.assertEqual(value['files'][0]['kind_hint_only'], 'unrecognized')
        self.assertNotIn('synthetic-unrecognized-kind', json.dumps(value))

    def test_bounds_and_observer_fault_do_not_promote(self):
        for i in range(8):
            self.write(self.child/(f'{i:032x}.podman-v2.000.json'), b'{"kind":"intent"}')
        with patch.object(diagnostics, 'ENTRY_LIMIT', 2):
            value = self.observe()
            self.assertTrue(value['truncated'])
            self.assertLessEqual(len(value['files']), 2)
        with patch.object(diagnostics, 'BYTE_LIMIT', 1):
            value = self.observe()
            self.assertEqual(value['files'], [])
            self.assertLessEqual(value['bytes_read'], 1)
        with patch.object(diagnostics, '_snapshot', side_effect=RuntimeError('synthetic-unexpected')):
            value = self.observe()
            self.assertFalse(value['qualification_pass'])
            self.assertFalse(value['action_authority'])
            self.assertNotIn('synthetic-unexpected', json.dumps(value))

    def test_refused_reads_are_charged_and_owned_fd_closes(self):
        path = self.child/self.name
        self.write(path, b'{"kind":"intent"}')
        parent = os.open(self.child, os.O_RDONLY | os.O_DIRECTORY)
        actual_fstat, actual_read, actual_close = os.fstat, os.read, os.close
        read_bytes, closed = [], []
        calls = 0
        def changed(fd):
            nonlocal calls
            value = actual_fstat(fd)
            calls += 1
            if calls == 2:
                values = {k: getattr(value, k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns']}
                values['st_size'] += 1
                return SimpleNamespace(**values)
            return value
        def read(fd, limit):
            raw = actual_read(fd, limit)
            read_bytes.append(len(raw))
            return raw
        def close(fd):
            closed.append(fd)
            return actual_close(fd)
        budget = {'bytes_read': 0, 'truncated': False}
        try:
            with patch.object(diagnostics.os, 'fstat', side_effect=changed), patch.object(diagnostics.os, 'read', side_effect=read), patch.object(diagnostics.os, 'close', side_effect=close):
                with self.assertRaises(ValueError):
                    diagnostics._read(parent, self.name, diagnostics.FILE_LIMIT, budget)
            self.assertEqual(budget['bytes_read'], sum(read_bytes))
            self.assertEqual(budget['bytes_read'], len(path.read_bytes()))
            self.assertEqual(len(closed), 1)
            with self.assertRaises(OSError):
                actual_fstat(closed[0])
        finally:
            actual_close(parent)

    def test_global_budget_includes_failed_reads_and_peer(self):
        raw = json.dumps({'kind': 'intent', 'padding': 'x'*20000}).encode()
        for i in range(130):
            self.write(self.child/(f'{i:032x}.podman-v2.000.json'), raw)
        self.write(self.stats, b'{"ignored":"fixed-stats-read-control"}')
        actual_fstat, actual_read, actual_open = os.fstat, os.read, os.open
        seen, consumed = {}, []
        def opened(*args, **kwargs):
            fd = actual_open(*args, **kwargs)
            seen[fd] = 0
            return fd
        def changed(fd):
            value = actual_fstat(fd)
            if (value.st_mode & 0o170000) == 0o100000:
                seen[fd] = seen.get(fd, 0)+1
                if seen[fd] % 2 == 0:
                    fields = {k: getattr(value, k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns']}
                    fields['st_size'] += 1
                    return SimpleNamespace(**fields)
            return value
        def read(fd, limit):
            data = actual_read(fd, limit)
            consumed.append(len(data))
            return data
        with patch.object(diagnostics.os, 'open', side_effect=opened), patch.object(diagnostics.os, 'fstat', side_effect=changed), patch.object(diagnostics.os, 'read', side_effect=read):
            value = self.observe()
        self.assertEqual(value['files'], [])
        self.assertEqual(value['bytes_read'], sum(consumed))
        self.assertLessEqual(sum(consumed), diagnostics.BYTE_LIMIT)
        self.assertGreater(value['bytes_read'], 2_000_000)
        self.assertTrue(value['truncated'])
        self.assertFalse(value['qualification_pass'])

    def test_finite_failure_hints_closed_bounded_and_never_authority(self):
        peer = {'classification': 'SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY',
                'binary_sha256': self.binary, 'connections': 1, 'authenticated': 1,
                'exec_accepted': 1, 'rejected_requests': 0, 'completed': 1, 'active': 0,
                'worker_exits': [1], 'outcomes': [], 'full_product_completion': False}
        self.write(self.stats, json.dumps(peer).encode())
        facts = {'kind': 'anv-remote-worker-failure-1', 'stage': 'capability-work',
                 'guard_phase': 'unavailable', 'guard_detail': 'unavailable', 'context': 'active',
                 'podman': {'phase': 'frozen-candidates', 'fence': 'post-current',
                            'context': 'deadline', 'elapsed_ms': 900000,
                            'phase_ms': 1200, 'remaining_ms': 0}}
        hints = {'kind': 'anv-fixture-worker-failure-hints-1', 'binary_sha256': self.binary,
                 'failures': [{'ordinal': 3, 'facts': facts}]}
        target = self.private/'worker-failures.json'
        self.write(target, json.dumps(hints).encode())
        before = target.stat()
        observed = self.observe()
        self.assertEqual(observed['worker_failures'], hints)
        self.assertEqual(observed['peer'], peer)
        self.assertFalse(observed['action_authority'])
        self.assertFalse(observed['qualification_pass'])
        self.assertFalse(observed['quiescence_proven'])
        self.assertEqual((target.stat().st_ino, target.stat().st_mtime_ns),
                         (before.st_ino, before.st_mtime_ns))
        for change in [
                {'stage': 'synthetic-private-provider-output'},
                {'raw_stderr': 'synthetic-private-provider-output'},
                {'context': 'synthetic-private-provider-output'},
                {'podman': facts['podman'] | {'fence': 'synthetic-private-provider-output'}},
                {'podman': facts['podman'] | {'elapsed_ms': True}},
                {'podman': facts['podman'] | {'remaining_ms': 86400001}}]:
            bad = hints | {'failures': [{'ordinal': 3, 'facts': facts | change}]}
            self.write(target, json.dumps(bad).encode())
            result = self.observe()
            self.assertIsNone(result['worker_failures'])
            self.assertEqual(result['peer'], peer)
            self.assertNotIn('synthetic-private-provider-output', json.dumps(result))
        for ordinal in [True, 0, 9]:
            self.write(target, json.dumps(hints | {'failures': [{'ordinal': ordinal, 'facts': facts}]}).encode())
            self.assertIsNone(self.observe()['worker_failures'])
        target.unlink()
        target.symlink_to(self.root/'unknown-private-input')
        self.assertIsNone(self.observe()['worker_failures'])


if __name__ == '__main__':
    unittest.main()
