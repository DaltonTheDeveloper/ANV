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
from unittest import mock
import ast
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('anv_assemble', ROOT / 'scripts/assemble-candidate.py')
assemble = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assemble)


class SourceArchive(unittest.TestCase):
    def fixture(self, root):
        repo=root/'repo';repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git','-c','core.hooksPath='+str(root/'no-hooks'),'-c','commit.gpgsign=false',*args],cwd=repo,stderr=subprocess.PIPE)
        git('init','-q');(repo/'file.txt').write_bytes(b'exact source\n');git('add','.')
        git('-c','user.name=ANV synthetic fixture','-c','user.email=synthetic@invalid','commit','-qm','synthetic')
        commit=git('rev-parse','HEAD').decode().strip();archive=root/'source.tar.gz'
        subprocess.run([sys.executable,str(ROOT/'scripts/source-archive.py'),str(archive)],cwd=repo,check=True,capture_output=True)
        return repo,commit,archive

    def test_pinned_function_namespace_and_bounded_inflation(self):
        with tempfile.TemporaryDirectory(prefix='anv-source-bounds-') as temporary:
            repo,commit,archive=self.fixture(pathlib.Path(temporary))
            # Match the historical candidate replay's function-only AST loader.
            nodes=[n for n in ast.parse((ROOT/'scripts/assemble-candidate.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='verify_source']
            namespace=dict(hashlib=__import__('hashlib'),gzip=gzip,io=io,pathlib=pathlib,subprocess=subprocess,tarfile=tarfile)
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'<pinned source verifier>','exec'),namespace)
            namespace['verify_source'](archive,commit,repo)
            class TooLargeCompressed:
                def stat(self):return types.SimpleNamespace(st_size=(256<<20)+1)
                def read_bytes(self):raise RuntimeError('unbounded compressed read attempted')
            with self.assertRaisesRegex(AssertionError,'compressed source bound'):
                assemble.verify_source(TooLargeCompressed(),commit,repo)
            class TooLargeInflated(bytes):
                def __len__(self):return (256<<20)+1
            stream=mock.MagicMock();stream.__enter__.return_value.read.return_value=TooLargeInflated(b'')
            with mock.patch.object(assemble.gzip,'open',return_value=stream):
                with self.assertRaises(AssertionError):assemble.verify_source(archive,commit,repo)
            stream.__enter__.return_value.read.assert_called_once_with((256<<20)+1)

    def test_special_sparse_and_logical_entry_bounds_before_read(self):
        with tempfile.TemporaryDirectory(prefix='anv-source-entry-') as temporary:
            root=pathlib.Path(temporary);repo,commit,_=self.fixture(root)
            for mode in ['oversize','sparse','symlink','directory-pax']:
                entry=tarfile.TarInfo('anv-source/file.txt');entry.mode=0o644
                if mode=='oversize':entry.size=(64<<20)+1
                elif mode=='sparse':entry.type=tarfile.GNUTYPE_SPARSE
                elif mode=='symlink':entry.type=tarfile.SYMTYPE;entry.linkname='/outside'
                else:entry.name='anv-source';entry.type=tarfile.DIRTYPE;entry.mode=0o755;entry.pax_headers={'ANV.unknown':'not-source-metadata'}
                raw=entry.tobuf(format=tarfile.PAX_FORMAT if mode=='directory-pax' else tarfile.GNU_FORMAT)+bytes(tarfile.RECORDSIZE)
                archive=root/(mode+'.tar.gz');archive.write_bytes(gzip.compress(raw,mtime=0))
                with self.assertRaisesRegex(AssertionError,'source entry bound' if mode=='oversize' else 'unsupported source extension' if mode=='directory-pax' else 'regular source entry required'):
                    assemble.verify_source(archive,commit,repo)

    def test_trailing_nonzero_source_bytes_refused(self):
        with tempfile.TemporaryDirectory(prefix='anv-source-trailing-') as temporary:
            root=pathlib.Path(temporary);repo,commit,archive=self.fixture(root)
            raw=bytearray(gzip.decompress(archive.read_bytes()));raw[-1]=1
            forged=root/'trailing.tar.gz';forged.write_bytes(gzip.compress(raw,mtime=0))
            with self.assertRaisesRegex(AssertionError,'nonzero trailing source TAR content'):
                assemble.verify_source(forged,commit,repo)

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
