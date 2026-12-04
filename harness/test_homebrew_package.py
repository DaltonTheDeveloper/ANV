"""Offline package/recipe controls with inert Mach-O headers; never execute them."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'packaging'))
import build_homebrew


class HomebrewPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='anv-brew-controls-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        raw = bytearray(128)
        raw[:4] = b'\xcf\xfa\xed\xfe'
        raw[4:8] = (0x01000007).to_bytes(4, 'little')
        raw[12:16] = (2).to_bytes(4, 'little')
        self.raw = bytes(raw)
        self.binary = self.base/'inert-header'
        self.binary.write_bytes(self.raw)
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.source = '1'*40

    def build(self, output='new', **changes):
        args = dict(binary=self.binary, expected=self.digest, architecture='amd64',
                    source=self.source, output=self.base/output)
        args.update(changes)
        return build_homebrew.build(**args)

    def test_deterministic_archive_and_local_recipe(self):
        old = os.umask(0o077)
        try:
            first = self.build('first')
            os.umask(0o022)
            second = self.build('second')
        finally:
            os.umask(old)
        self.assertEqual(first, second)
        a = self.base/'first/anv-development-darwin-amd64.tar.gz'
        b = self.base/'second/anv-development-darwin-amd64.tar.gz'
        self.assertEqual(a.read_bytes(), b.read_bytes())
        recipe = (a.parent/'anv-development.rb').read_bytes()
        self.assertEqual(recipe, build_homebrew.formula(a, first, 'amd64'))
        self.assertIn(b"depends_on arch: :x86_64", recipe)
        self.assertIn(b"url 'file:///", recipe)

    def test_bad_input_checksum_architecture_source_and_existing_paths(self):
        for changes in ({'expected': '0'*64}, {'architecture': 'arm64'},
                        {'architecture': 'mips'}, {'source': '../bad'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.build(**changes)
            self.assertFalse((self.base/'new').exists())
        alias = self.base/'alias'
        alias.symlink_to(self.binary)
        with self.assertRaises(OSError):
            self.build(binary=alias)
        if hasattr(os, 'mkfifo'):
            fifo = self.base/'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                self.build(binary=fifo)
        output = self.base/'new'
        output.mkdir()
        retained = output/'retained'
        retained.write_bytes(b'retained')
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(retained.read_bytes(), b'retained')

    def test_archive_rejects_extra_links_setid_duplicates_and_changed_bytes(self):
        files = build_homebrew.contents(self.raw, self.digest, 'amd64', self.source)
        for attack in ['extra', 'link', 'setid', 'duplicate', 'changed']:
            with self.subTest(attack=attack):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as tar:
                    root = tarfile.TarInfo(build_homebrew.PREFIX)
                    root.type, root.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(root)
                    for name, (raw, mode) in files.items():
                        member = tarfile.TarInfo(build_homebrew.PREFIX+'/'+name)
                        member.mode, member.size = mode, len(raw)
                        if name == 'anv':
                            if attack == 'link':
                                member.type, member.linkname, member.size = tarfile.SYMTYPE, '/outside', 0
                            elif attack == 'setid':
                                member.mode = 0o4755
                            elif attack == 'changed':
                                raw = b'x'*len(raw)
                        tar.addfile(member, io.BytesIO(raw) if member.isreg() else None)
                        if name == 'anv' and attack == 'duplicate':
                            tar.addfile(member, io.BytesIO(raw))
                    if attack == 'extra':
                        tar.addfile(tarfile.TarInfo('unreviewed'))
                bad = gzip.compress(output.getvalue(), mtime=0)
                with self.assertRaises(ValueError):
                    build_homebrew.inspect(bad, files)

    def test_local_uri_cannot_inject_ruby(self):
        path = self.base/"#{system('unexpected')}'\\\narchive.tar.gz"
        recipe = build_homebrew.formula(path, self.digest, 'arm64').decode()
        self.assertNotIn("#{system", recipe)
        self.assertNotIn("'unexpected'", recipe)
        self.assertIn('%23%7B', recipe)
        self.assertIn('depends_on arch: :arm64', recipe)
        self.assertEqual(recipe.count('  def install\n'), 1)
        self.assertEqual(recipe.count('  test do\n'), 1)


if __name__ == '__main__':
    unittest.main()
