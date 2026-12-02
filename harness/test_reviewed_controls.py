"""Positive/negative proof controls, distinct from actual Docker acceptance."""
import ast
import errno
import fcntl
import json
import os
from pathlib import Path
import selectors
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

from reviewed_controls import (PRIMITIVES, ROOT_MARKER, publish_evidence,
                               split_runtime_status, verify_native_prelude)


class ReviewedProofControls(unittest.TestCase):
    def test_original_transaction_prefix(self):
        transaction='a'*32
        phase=b'ANV: staging refused\n'
        valid=b'runtime transaction: '+transaction.encode()+b'\n'+phase
        self.assertEqual(split_runtime_status(valid, True), (transaction, phase))
        self.assertEqual(split_runtime_status(phase, False), (None, phase))
        for data in (phase, b'noise\n'+valid, valid+valid, valid.replace(b'a'*32, b'A'*32),
                     valid.replace(b'a'*32, b'a'*31), valid.replace(b'\n', b'\r\n', 1)):
            with self.subTest(data=data), self.assertRaises(AssertionError):split_runtime_status(data, True)
        with self.assertRaises(AssertionError):split_runtime_status(valid, False)

    def test_root_suite_cannot_be_zero_tests_or_nonroot(self):
        log=ROOT_MARKER+b'\n'
        log+=b''.join(('--- PASS: '+name+' (0.01s)\n').encode() for name in PRIMITIVES)
        for name in ('hard.txt', 'link.txt', 'dangling.txt', 'parent-link/child.txt',
                     'present.txt/child', 'pipe.txt', 'socket.txt', 'nested', 'oversize.txt'):
            log+=('    --- PASS: '+PRIMITIVES[0]+'/'+name+' (0.00s)\n').encode()
        log+=b'PASS\n'
        verify_native_prelude(log)
        for bad in (b'PASS\n', b'testing: warning: no tests to run\nPASS\n',
                    log.replace(ROOT_MARKER, b'non-root refusal'),
                    log.replace(b'--- PASS: '+PRIMITIVES[1].encode(), b'--- SKIP: '+PRIMITIVES[1].encode()),
                    log.replace(b'/socket.txt ', b'/other.txt ')):
            with self.subTest(bad=bad[-120:]), self.assertRaises(AssertionError):verify_native_prelude(bad)

    def test_finite_publication_and_failure_preserves_false_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'legacy-full.stdout').write_bytes(b'synthetic transcript')
            report={'qualification_pass':True}
            publish_evidence(root, os.geteuid(), os.getegid(), report)
            self.assertTrue(json.loads((root/'reviewed.json').read_bytes())['finite_evidence_publication_verified'])
        for mode in ('unknown', 'directory', 'symlink', 'hardlink', 'metadata-failure'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root=Path(temp);known=root/'legacy-full.stdout'
                if mode=='unknown':(root/'unexpected').write_bytes(b'not adopted')
                elif mode=='directory':known.mkdir()
                elif mode=='symlink':known.symlink_to('/dev/null')
                elif mode=='hardlink':
                    original=root.parent/(root.name+'-original');original.write_bytes(b'synthetic')
                    self.addCleanup(original.unlink);os.link(original, known)
                else:known.write_bytes(b'synthetic')
                report={'qualification_pass':True}
                with patch('reviewed_controls.os.fchmod', side_effect=OSError('synthetic fault')) if mode=='metadata-failure' else _unchanged():
                    with self.assertRaises((AssertionError, OSError)):publish_evidence(root, os.geteuid(), os.getegid(), report)
                self.assertFalse(report['qualification_pass'])
                self.assertFalse(json.loads((root/'reviewed.json').read_bytes())['qualification_pass'])

    def test_report_write_sync_and_close_faults_cannot_leave_success(self):
        for operation in ('write', 'fsync', 'close'):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as temp:
                root=Path(temp);(root/'legacy-full.stdout').write_bytes(b'synthetic')
                report={'qualification_pass':True};original=getattr(os, operation);seen=False
                def fail_once(*args):
                    nonlocal seen
                    if not seen:
                        seen=True
                        if operation=='close':original(*args)
                        raise OSError('synthetic '+operation+' fault')
                    return original(*args)
                with patch('reviewed_controls.os.'+operation, side_effect=fail_once):
                    with self.assertRaises(OSError):publish_evidence(root, os.geteuid(), os.getegid(), report)
                self.assertTrue(seen)
                self.assertFalse(report['qualification_pass'])
                stored=json.loads((root/'reviewed.json').read_bytes())
                self.assertFalse(stored['qualification_pass'])
                self.assertFalse(stored['finite_evidence_publication_verified'])
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);report={'qualification_pass':True}
            with patch('reviewed_controls.os.fsync', side_effect=OSError('persistent synthetic storage fault')):
                with self.assertRaises(OSError):publish_evidence(root, os.geteuid(), os.getegid(), report)
            self.assertFalse(json.loads((root/'reviewed.json').read_bytes())['qualification_pass'])

    @unittest.skipUnless(sys.platform=='linux', 'actual Linux PTY/pipe control')
    def test_actual_pipe_and_pty_transcripts_reach_eof(self):
        source=Path(__file__).with_name('reviewed_workspace.py').read_text()
        function=next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name=='new_process')
        namespace=dict(globals(), env={'PATH':'/usr/local/bin:/usr/bin:/bin'})
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<exact new_process source>', 'exec'), namespace)
        # Each child writes more than the former four-read post-exit cap.
        payload=b'x'*60000+b'ENDMARKER\n'
        for terminal in (False, True):
            with self.subTest(terminal=terminal):
                session=namespace['new_process']([sys.executable, '-c',
                    'import os;os.write(1,b"x"*60000+b"ENDMARKER\\n");os.write(2,b"ERR-END\\n")'], terminal)
                proc, buffers, pump, wait, finish, close, master, state, original=session
                try:
                    if not terminal:
                        # Permit the complete transcript to queue before finish,
                        # so a short post-exit drain cannot pass accidentally.
                        try:fcntl.fcntl(proc.stdout.fileno(), fcntl.F_SETPIPE_SZ, 65536)
                        except PermissionError:pass
                        deadline=time.monotonic()+.5
                        while proc.poll() is None and time.monotonic()<deadline:time.sleep(.005)
                    code, data=finish()
                    self.assertEqual(code, 0)
                    self.assertEqual(data['stdout'], payload.replace(b'\n', b'\r\n') if terminal else payload)
                    self.assertEqual(data['stderr'], b'ERR-END\n')
                    self.assertTrue(state['transcript_complete'])
                    if terminal:self.assertTrue(state['restored_before_close'])
                finally:close()


class _unchanged:
    def __enter__(self):return self
    def __exit__(self, *args):return False


if __name__=='__main__':unittest.main()
