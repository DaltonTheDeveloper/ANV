"""Public archive and file-only replay controls; never a real-agent positive."""
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import online_agent_acceptance as acceptance

spec = importlib.util.spec_from_file_location('anv_codex_context',acceptance.ROOT/'examples/online-agent/build_context.py')
context = importlib.util.module_from_spec(spec)
spec.loader.exec_module(context)


class OnlineAcceptanceAssetTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='anv-online-assets-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def archive(self,extra=None):
        stream = io.BytesIO()
        target = 'test-linux-target'
        with tarfile.open(fileobj=stream,mode='w:gz') as tar:
            rows = [('package/vendor/'+target+'/'+name,b'public inert fixture\n') for name in context.SELECTED]
            rows += [('package/package.json',b'{}\n'),('package/README.md',b'Public test package\n')]
            if extra:
                rows.append(extra)
            for name,raw in rows:
                member = tarfile.TarInfo(name)
                member.size,member.mode = len(raw),0o755
                tar.addfile(member,io.BytesIO(raw))
        archive = self.root/'archive.tgz'
        archive.write_bytes(stream.getvalue())
        lock = {'codex_version':'inert-test-not-real-agent','python_base':'public-test@sha256:'+'0'*64,
                'packages':{'amd64':{'target':target,'url':'https://invalid.example/never-used',
                                    'sha512':base64.b64encode(hashlib.sha512(stream.getvalue()).digest()).decode()}}}
        inputs = self.root/'inputs'
        inputs.mkdir()
        (inputs/'codex.lock.json').write_text(json.dumps(lock))
        for name in ['anv-codex-agent','anv-online-verify']:
            (inputs/name).write_bytes(b'inert test source\n')
        return archive,inputs

    def test_verified_archive_context_no_execution_and_fresh_output(self):
        archive,inputs = self.archive()
        with mock.patch.object(context,'HERE',inputs):
            report = context.prepare('amd64',self.root/'context',archive)
            self.assertFalse(report['native_execution_verified'])
            self.assertFalse(report['contains_auth_or_project_source'])
            with self.assertRaises(ValueError):
                context.prepare('amd64',self.root/'context',archive)
        self.assertEqual((self.root/'context/vendor/test-linux-target/bin/codex').read_bytes(),b'public inert fixture\n')

    def test_corrupt_and_duplicate_selected_archive_members_refuse(self):
        archive,inputs = self.archive(('package/vendor/test-linux-target/bin/codex',b'duplicate'))
        with mock.patch.object(context,'HERE',inputs),self.assertRaises(ValueError):
            context.prepare('amd64',self.root/'duplicate-context',archive)
        self.assertFalse((self.root/'duplicate-context/context.json').exists())
        archive.write_bytes(b'changed')
        with mock.patch.object(context,'HERE',inputs),self.assertRaises(ValueError):
            context.prepare('amd64',self.root/'corrupt-context',archive)
        self.assertFalse((self.root/'corrupt-context').exists())

    def test_patch_replay_is_file_only_and_rejects_other_paths(self):
        patch = (b'diff --git a/calculator.py b/calculator.py\n--- a/calculator.py\n+++ b/calculator.py\n'
                 b'@@ -1,2 +1,2 @@\n raise RuntimeError("must never execute on host")\n-return 1\n+return 2\n')
        originals = {'calculator.py':b'raise RuntimeError("must never execute on host")\nreturn 1\n',
                     'test_calculator.py':b'original test bytes\n'}
        def run(argv,env):
            result = subprocess.run(list(map(str,argv)),env=env,capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode())
        acceptance.replay_calculator_patch(patch,self.root/'candidate',originals,run)
        self.assertIn(b'return 2',(self.root/'candidate/calculator.py').read_bytes())
        refused = patch.replace(b'calculator.py',b'../outside.py')
        with self.assertRaises(ValueError):
            acceptance.replay_calculator_patch(refused,self.root/'refused',originals,run)
        self.assertFalse((self.root/'refused').exists())


if __name__=='__main__':
    unittest.main()
