"""Real dpkg-deb archive controls with inert synthetic ELF-header payloads.

These tests never install a package or execute the synthetic payload.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'packaging'))
import build_deb


@unittest.skipUnless(sys.platform == 'linux' and Path('/usr/bin/dpkg-deb').exists(), 'Linux dpkg-deb required')
class DebianPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='anv-deb-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        raw = bytearray(128)
        raw[:7] = b'\x7fELF\x02\x01\x01'
        raw[16:20] = b'\x02\x00\x3e\x00'
        self.raw = bytes(raw)
        self.binary = self.base / 'synthetic-inert-header'
        self.binary.write_bytes(self.raw)
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.source = '1'*40

    def build(self, name='candidate.deb', **changes):
        values = dict(binary=self.binary, expected=self.digest, architecture='amd64',
                      source_commit=self.source, output=self.base / name)
        values.update(changes)
        return build_deb.build(**values)

    def test_repeatable_closed_archive_under_different_umasks(self):
        old = os.umask(0o077)
        try:
            first = self.build('a.deb')
            os.umask(0o022)
            second = self.build('b.deb')
        finally:
            os.umask(old)
        self.assertEqual(first, second)
        self.assertEqual((self.base / 'a.deb').read_bytes(), (self.base / 'b.deb').read_bytes())
        build_deb.inspect(self.base / 'a.deb', build_deb.contents(self.raw, self.digest, 'amd64', self.source), 'amd64')

    def test_mismatch_inputs_refuse_before_output(self):
        for changes in ({'expected': '0'*64}, {'architecture': 'arm64'},
                        {'architecture': 'mips'}, {'source_commit': '../bad'}, {'expected': 'A'*64}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.build(**changes)
            self.assertFalse((self.base / 'candidate.deb').exists())
        self.binary.write_bytes(b'not a native ELF binary')
        with self.assertRaises(ValueError):
            self.build(expected=hashlib.sha256(self.binary.read_bytes()).hexdigest())

    def test_symlink_and_sparse_oversize_input_refuse(self):
        alias = self.base / 'alias'
        alias.symlink_to(self.binary)
        with self.assertRaises(OSError):
            self.build(binary=alias)
        fifo = self.base / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            self.build(binary=fifo)
        with self.binary.open('wb') as stream:
            stream.truncate(build_deb.LIMIT+1)
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse((self.base / 'candidate.deb').exists())

    def test_existing_output_and_alias_never_overwritten(self):
        output = self.base / 'candidate.deb'
        output.write_bytes(b'retained existing data')
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(output.read_bytes(), b'retained existing data')
        output.unlink()
        output.symlink_to(self.binary)
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(self.binary.read_bytes(), self.raw)

    def test_real_repacked_hooks_and_setid_are_refused(self):
        self.build()
        original = self.base / 'candidate.deb'
        for attack in ('hook', 'setid', 'extra', 'changed'):
            with self.subTest(attack=attack):
                tree = self.base / attack
                subprocess.run(['/usr/bin/dpkg-deb', '--raw-extract', str(original), str(tree)],
                               check=True, capture_output=True, env=build_deb.ENV)
                if attack == 'hook':
                    (tree / 'DEBIAN/preinst').write_bytes(b'#!/bin/sh\nexit 0\n')
                    (tree / 'DEBIAN/preinst').chmod(0o755)
                elif attack == 'setid':
                    (tree / 'usr/bin/anv').chmod(0o4755)
                elif attack == 'extra':
                    (tree / 'unreviewed-file').write_bytes(b'synthetic')
                else:
                    (tree / 'usr/bin/anv').write_bytes(b'changed')
                # Keep canonical timestamps so refusal reaches changed facts.
                for p in list(tree.rglob('*')) + [tree]:
                    os.utime(p, ns=(0, 0))
                bad = self.base / (attack+'.deb')
                subprocess.run(['/usr/bin/dpkg-deb', '--root-owner-group', '--build', str(tree), str(bad)],
                               check=True, capture_output=True, env=build_deb.ENV)
                with self.assertRaises(ValueError):
                    build_deb.inspect(bad, build_deb.contents(self.raw, self.digest, 'amd64', self.source), 'amd64')


if __name__ == '__main__':
    unittest.main()
