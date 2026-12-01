"""Real Git fixtures for exact source packaging, independent of checkout EOLs."""
import gzip
import importlib.util
import io
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('anv_assemble', ROOT / 'scripts/assemble-candidate.py')
assemble = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assemble)


class SourceArchive(unittest.TestCase):
    def test_exact_blobs_modes_determinism_and_changed_content_refusal(self):
        with tempfile.TemporaryDirectory(prefix='anv-source-fixture-') as temporary:
            root = pathlib.Path(temporary)
            repo = root / 'repo'
            repo.mkdir()
            def git(*argv):
                return subprocess.check_output(['git', '-c', 'core.hooksPath='+str(root / 'no-hooks'), '-c', 'commit.gpgsign=false', *argv], cwd=repo, stderr=subprocess.PIPE)
            git('init', '-q')
            # Store these exact bytes, then enable a conflicting checkout EOL
            # preference. Packaging must use committed blobs regardless.
            git('config', 'core.autocrlf', 'false')
            fixtures = {'crlf.txt': b'first\r\nsecond\r\n', 'binary.dat': bytes(range(256)), 'tool.sh': b'#!/bin/sh\nexit 0\n'}
            for name, data in fixtures.items():
                (repo / name).write_bytes(data)
            git('add', '.')
            git('update-index', '--chmod=+x', 'tool.sh')
            git('-c', 'user.name=ANV synthetic fixture', '-c', 'user.email=synthetic@invalid', 'commit', '-qm', 'synthetic fixture')
            commit = git('rev-parse', 'HEAD').decode().strip()
            git('config', 'core.autocrlf', 'true')
            # Also modify the working copy: archive must still contain the
            # reviewed commit's bytes, not this uncommitted replacement.
            (repo / 'crlf.txt').write_bytes(b'uncommitted working content\n')
            outputs = [root / 'a.tar.gz', root / 'b.tar.gz']
            for output in outputs:
                subprocess.run([sys.executable, str(ROOT / 'scripts/source-archive.py'), str(output)], cwd=repo, check=True, capture_output=True)
                assemble.verify_source(output, commit, repo)
            self.assertEqual(outputs[0].read_bytes(), outputs[1].read_bytes())
            with tarfile.open(outputs[0], 'r:gz') as archive:
                for name, data in fixtures.items():
                    self.assertEqual(archive.extractfile('anv-source/'+name).read(), data)
                self.assertEqual(archive.getmember('anv-source/tool.sh').mode, 0o755)
                members = [(info, archive.extractfile(info).read() if info.isfile() else None) for info in archive.getmembers()]
            forged = root / 'forged.tar.gz'
            with forged.open('xb') as destination, gzip.GzipFile(filename='', mode='wb', fileobj=destination, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
                    for info, data in members:
                        if info.name == 'anv-source/crlf.txt':
                            data = b'changed source\n'
                            info.size = len(data)
                        archive.addfile(info, io.BytesIO(data) if data is not None else None)
            with self.assertRaises(AssertionError):
                assemble.verify_source(forged, commit, repo)


if __name__ == '__main__':
    unittest.main()
