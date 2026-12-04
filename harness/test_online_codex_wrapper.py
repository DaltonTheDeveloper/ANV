"""Controlled wrapper layout tests; no real network, credential or Codex call."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE=Path(__file__).resolve().parent.parent/'examples/online-agent/anv-codex-agent'
loader=importlib.machinery.SourceFileLoader('anv_codex_layout_wrapper',str(SOURCE))
spec=importlib.util.spec_from_loader(loader.name,loader)
wrapper=importlib.util.module_from_spec(spec)
loader.exec_module(wrapper)


class CodexPrivateLayoutTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-codex-layout-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.auth=self.root/'auth';self.auth.mkdir(mode=0o700)

    def assert_sibling_layout(self,environment):
        temporary=Path(environment['TMPDIR'])
        self.assertEqual(temporary,self.auth/'tmp')
        self.assertEqual(stat.S_IMODE(temporary.stat().st_mode),0o700)
        for name in ['HOME','CODEX_HOME']:
            home=Path(environment[name])
            self.assertEqual(home.parent,self.auth)
            self.assertNotEqual(home,temporary)
            self.assertNotIn(temporary,home.parents)
            self.assertNotIn(home,temporary.parents)
            self.assertEqual(stat.S_IMODE(home.stat().st_mode),0o700)

    @unittest.skipUnless(os.name=='posix','Image-wrapper POSIX layout control')
    def test_source_free_capability_uses_sibling_tmp_and_keeps_stderr_strict(self):
        work=self.root/'work';work.mkdir()
        (work/'capability.txt').write_text('public synthetic capability\n')
        policy={'kind':'anv-direct-ip-egress-1','destinations':[{'host':'public.example','addresses':['1.1.1.1'],'port':443}]}
        (work/'online-policy.json').write_text(json.dumps(policy))
        def mapped_path(name):
            return work/Path(name).name if str(name).startswith('/work/') else Path(name)
        observed=[]
        def owned_tool(argv,**kwargs):
            self.assert_sibling_layout(kwargs['env'])
            self.assertEqual(kwargs['stdin'],subprocess.DEVNULL)
            self.assertTrue(kwargs['close_fds'])
            observed.append(argv)
            return SimpleNamespace(returncode=0,stdout=b'ANV_CODEX_TOOL_CAPABILITY_PASS\n',stderr=b'')
        with mock.patch.object(wrapper,'AUTH',self.auth),mock.patch.object(wrapper,'Path',side_effect=mapped_path),mock.patch.object(wrapper.socket,'create_connection') as connect,mock.patch.object(wrapper.ssl,'create_default_context'),mock.patch.object(wrapper.subprocess,'run',side_effect=owned_tool),mock.patch.object(wrapper.os,'write') as output:
            self.assertEqual(wrapper.capability(),0)
            output.assert_called_once_with(1,b'ANV_ONLINE_CAPABILITY_PASS\n')
        self.assertEqual(len(observed),1)
        self.assertEqual(observed[0][1:5],['-c','sandbox_mode="danger-full-access"','sandbox','--'])
        # A second fresh authored fixture proves stderr is still a refusal,
        # rather than making the observed Codex warning acceptable.
        auth=self.root/'second-auth';auth.mkdir(mode=0o700)
        with mock.patch.object(wrapper,'AUTH',auth),mock.patch.object(wrapper,'Path',side_effect=mapped_path),mock.patch.object(wrapper.socket,'create_connection'),mock.patch.object(wrapper.ssl,'create_default_context'),mock.patch.object(wrapper.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=b'ANV_CODEX_TOOL_CAPABILITY_PASS\n',stderr=b'synthetic warning\n')),mock.patch.object(wrapper.os,'write') as output:
            self.assertEqual(wrapper.capability(),77)
            output.assert_called_once_with(2,b'ANV_CODEX_TOOL_CAPABILITY_FAILED\n')

    @unittest.skipUnless(os.name=='posix','Image-wrapper POSIX layout control')
    def test_real_mode_layout_applies_to_login_and_exec_without_auth_argv(self):
        # Authored dummy file only; fake UID observations model wrapper layout,
        # not real guard admission or provider/model acceptance.
        key=self.auth/'provider-key';key.write_bytes(b'sk-synthetic-layout-only');key.chmod(0o600)
        base=type(self.auth)
        class SyntheticOwnedRoot(base):
            def lstat(path):
                info=super().lstat()
                return SimpleNamespace(st_mode=info.st_mode,st_uid=65534)
        class SyntheticOS:
            def __getattr__(self,name):return getattr(os,name)
            def getuid(self):return 65534
            def geteuid(self):return 65534
            def fstat(self,fd):
                info=os.fstat(fd)
                return SimpleNamespace(st_mode=info.st_mode,st_uid=65534,st_nlink=info.st_nlink,st_size=info.st_size)
            def write(self,fd,data):return len(data)
        observed=[]
        def owned_process(argv,**kwargs):
            self.assert_sibling_layout(kwargs['env'])
            self.assertTrue(kwargs['close_fds'])
            self.assertFalse(any('sk-synthetic' in str(value) for value in argv))
            if argv[1]=='login':self.assertNotEqual(kwargs['stdin'],subprocess.DEVNULL)
            else:self.assertEqual(kwargs['stdin'],subprocess.DEVNULL)
            observed.append(argv)
            return SimpleNamespace(returncode=0)
        with mock.patch.object(wrapper,'AUTH',SyntheticOwnedRoot(self.auth)),mock.patch.object(wrapper,'KEY',key),mock.patch.object(wrapper,'os',SyntheticOS()),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['anv-codex-agent','--task','Edit the synthetic fixture']),mock.patch.object(wrapper.subprocess,'run',side_effect=owned_process):
            self.assertEqual(wrapper.main(),0)
        self.assertEqual([argv[1] for argv in observed],['login','exec'])
        self.assertIn('--strict-config',observed[1])
        self.assertIn('--ephemeral',observed[1])


if __name__=='__main__':
    unittest.main()
