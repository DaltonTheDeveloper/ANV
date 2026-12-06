"""Owned inert ELF fixtures; no binary, container or application executes."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location('trusted_context', Path(__file__).with_name('build_context.py'))
CONTEXT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTEXT)


def inert_elf(architecture='amd64', segment=1):
    raw = bytearray(128)
    raw[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', raw, 16, 2, {'amd64': 62, 'arm64': 183}[architecture])
    struct.pack_into('<Q', raw, 32, 64)
    struct.pack_into('<HH', raw, 54, 56, 1)
    struct.pack_into('<I', raw, 64, segment)
    return bytes(raw)


class ContextControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.first = self.root / 'reviewed-bootstrap'
        self.second = self.root / 'reviewed-application'
        self.first.write_bytes(inert_elf())
        self.second.write_bytes(inert_elf() + b'public-inert-app')

    def args(self, output='context'):
        return [str(self.first), hashlib.sha256(self.first.read_bytes()).hexdigest(),
                str(self.second), hashlib.sha256(self.second.read_bytes()).hexdigest(),
                'amd64', str(self.root / output)]

    def test_raw_copy_closed_context_and_manifest_digest_without_execution(self):
        args = self.args()
        # A public context builder has no execution API. Import and raw copying
        # must not acquire one as an incidental implementation dependency.
        with patch('subprocess.run', side_effect=AssertionError('execution forbidden')), patch('os.system', side_effect=AssertionError('execution forbidden')):
            result = CONTEXT.prepare(*args)
        output = self.root / 'context'
        self.assertEqual(sorted(p.name for p in output.iterdir()), ['Dockerfile', 'application', 'application-manifest.json', 'bootstrap'])
        self.assertEqual((output / 'bootstrap').read_bytes(), self.first.read_bytes())
        self.assertEqual((output / 'application').read_bytes(), self.second.read_bytes())
        raw = (output / 'application-manifest.json').read_bytes()
        self.assertEqual(result['manifest_sha256'], hashlib.sha256(raw).hexdigest())
        manifest = json.loads(raw)
        self.assertEqual(manifest['allowed_data_names'], ['APP_A', 'APP_B'])
        self.assertEqual(manifest['network'], 'none')
        self.assertEqual(manifest['output'], 'discard')
        self.assertFalse(result['image_built'])
        self.assertFalse(result['native_qualified'])
        docker = (output / 'Dockerfile').read_text()
        self.assertEqual(docker.splitlines()[0], 'FROM scratch')
        self.assertIn('LABEL org.anv.manifest.sha256=' + result['manifest_sha256'], docker)
        self.assertFalse(any(line.startswith(('RUN ', 'ADD ', 'ENTRYPOINT ', 'CMD ', 'VOLUME ')) for line in docker.splitlines()))

    def test_digest_arch_dynamic_interpreter_and_header_refuse_before_output(self):
        for name in ['digest', 'architecture', 'dynamic', 'interpreter', 'header', 'program-bound']:
            with self.subTest(name=name):
                self.first.write_bytes(inert_elf())
                args = self.args(name)
                if name == 'digest':
                    args[1] = '0' * 64
                elif name == 'architecture':
                    args[4] = 'arm64'
                elif name in {'dynamic', 'interpreter'}:
                    self.first.write_bytes(inert_elf(segment=2 if name == 'dynamic' else 3))
                    args[1] = hashlib.sha256(self.first.read_bytes()).hexdigest()
                else:
                    raw = bytearray(inert_elf())
                    if name == 'header':
                        raw[0] = 0
                    else:
                        struct.pack_into('<Q', raw, 32, 120)
                    self.first.write_bytes(raw)
                    args[1] = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(ValueError):
                    CONTEXT.prepare(*args)
                self.assertFalse(Path(args[-1]).exists())

    def test_symlink_hardlink_oversize_and_existing_destination_refuse(self):
        args = self.args()
        linked = self.root / 'linked'
        linked.symlink_to(self.first)
        with self.assertRaises(OSError):
            CONTEXT.prepare(str(linked), *args[1:])
        linked.unlink()
        import os
        os.link(self.first, linked)
        with self.assertRaises(ValueError):
            CONTEXT.prepare(*args)
        linked.unlink()
        with patch.object(CONTEXT, 'LIMIT', 64):
            with self.assertRaises(ValueError):
                CONTEXT.prepare(*args)
        Path(args[-1]).mkdir()
        with self.assertRaises(ValueError):
            CONTEXT.prepare(*args)
        self.assertEqual(list(Path(args[-1]).iterdir()), [])

    def test_arm64_public_binary_copy_is_not_native_qualification(self):
        self.first.write_bytes(inert_elf('arm64'))
        self.second.write_bytes(inert_elf('arm64'))
        args = self.args()
        args[4] = 'arm64'
        result = CONTEXT.prepare(*args)
        self.assertEqual(result['architecture'], 'arm64')
        self.assertFalse(result['native_qualified'])


if __name__ == '__main__':
    unittest.main()
