"""Authored PTY wrapper controls; no model, provider account or Codex operation."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE=Path(__file__).resolve().parent.parent/'examples/online-agent/anv-codex-agent-pty'
sys.path.insert(0,str(SOURCE.parent))
loader=importlib.machinery.SourceFileLoader('anv_codex_pty_wrapper',str(SOURCE))
spec=importlib.util.spec_from_loader(loader.name,loader)
wrapper=importlib.util.module_from_spec(spec);loader.exec_module(wrapper)


class ControlledPTYWrapperTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-codex-pty-control-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name);self.auth=self.root/'auth';self.auth.mkdir(mode=0o700)
        base=type(self.auth)
        class SyntheticOwnedRoot(base):
            def lstat(path):
                info=super().lstat();return SimpleNamespace(st_mode=info.st_mode,st_uid=65534)
        self.owned=SyntheticOwnedRoot(self.auth)

    def environment_is_closed_and_sibling(self,env):
        self.assertEqual(env['TERM'],'xterm-256color')
        self.assertEqual(env['CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT'],'1')
        temporary=Path(env['TMPDIR']);self.assertEqual(temporary,self.auth/'tmp')
        for name in ['HOME','CODEX_HOME']:
            home=Path(env[name]);self.assertEqual(home.parent,self.auth)
            self.assertNotIn(temporary,home.parents);self.assertNotEqual(home,temporary)
            self.assertEqual(stat.S_IMODE(home.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE(temporary.stat().st_mode),0o700)
        self.assertNotIn('OPENAI_API_KEY',env);self.assertNotIn('ANV_PROJECT_TOKEN',env)

    def fake_os(self,*,key_allowed):
        owner=self
        class SyntheticOS:
            opened=[]
            writes=[]
            def __getattr__(self,name):return getattr(os,name)
            def getuid(self):return 65534
            def geteuid(self):return 65534
            def isatty(self,fd):return fd in (0,1,2)
            def open(self,path,flags):
                owner.assertTrue(key_allowed,'Capability branch read provider auth')
                fd=os.open(path,flags);self.opened.append(fd);return fd
            def write(self,fd,data):
                self.writes.append((fd,data));return len(data)
            def fstat(self,fd):
                info=os.fstat(fd)
                return SimpleNamespace(st_mode=info.st_mode,st_uid=65534,st_nlink=info.st_nlink,st_size=info.st_size)
        return SyntheticOS()

    @unittest.skipUnless(os.name=='posix','Image entrypoint POSIX-only control')
    def test_capability_inherits_tty_and_never_opens_provider_key(self):
        system=self.fake_os(key_allowed=False)
        def controlled(argv,**options):
            self.assertEqual(argv[1:5],['-c','sandbox_mode="danger-full-access"','sandbox','--'])
            self.assertEqual(argv[-1],wrapper.TTY_CONTROL)
            self.assertNotIn('stdin',options);self.assertNotIn('stdout',options);self.assertNotIn('stderr',options)
            self.assertTrue(options['close_fds']);self.environment_is_closed_and_sibling(options['env'])
            return SimpleNamespace(returncode=0)
        with mock.patch.dict(os.environ,{'CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT':'0'}),mock.patch.object(wrapper,'AUTH',self.owned),mock.patch.object(wrapper,'os',system),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task','ANV_ONLINE_TTY_CAPABILITY']),mock.patch.object(wrapper.subprocess,'run',side_effect=controlled):
            self.assertEqual(wrapper.main(),0)
        self.assertEqual(system.opened,[])
        with mock.patch.object(wrapper,'os',system),mock.patch.object(system,'isatty',return_value=False),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task','Ordinary interactive task']):
            self.assertEqual(wrapper.main(),77)
        self.assertEqual(system.opened,[])

    @unittest.skipUnless(os.name=='posix','Image entrypoint POSIX-only control')
    def test_login_owns_only_credential_file_stdin_and_relay_starts_after_key_fd_closed(self):
        key=self.auth/'provider-key';key.write_bytes(b'sk-synthetic-pty-control');key.chmod(0o600)
        system=self.fake_os(key_allowed=True);seen=[]
        class RelayRecorded(Exception):pass
        def login(argv,**options):
            self.assertEqual(argv,[wrapper.CODEX,'login','--with-api-key'])
            self.assertNotIn(options['stdin'].fileno(),(0,1,2))
            self.assertTrue(stat.S_ISREG(os.fstat(options['stdin'].fileno()).st_mode))
            self.assertEqual(options['stdout'],subprocess.DEVNULL);self.assertEqual(options['stderr'],subprocess.DEVNULL)
            self.assertTrue(options['close_fds']);self.environment_is_closed_and_sibling(options['env'])
            seen.append('login');return SimpleNamespace(returncode=0)
        def execute(argv,env):
            self.assertEqual(seen,['login']);self.assertEqual(argv[0],wrapper.CODEX)
            self.assertIn('--no-alt-screen',argv);self.assertIn('--no-daemon',argv);self.assertIn('--strict-config',argv)
            self.assertEqual(argv[-2:],['--','--cloud'])
            self.assertNotIn('exec',argv);self.assertNotIn('--ephemeral',argv);self.assertNotIn('--ignore-rules',argv)
            self.assertNotIn('sk-synthetic',str(argv)+str(env));self.environment_is_closed_and_sibling(env)
            self.assertEqual(len(system.opened),1)
            with self.assertRaises(OSError):os.fstat(system.opened[0])
            raise RelayRecorded()
        with mock.patch.dict(os.environ,{'CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT':'0'}),mock.patch.object(wrapper,'AUTH',self.owned),mock.patch.object(wrapper,'KEY',key),mock.patch.object(wrapper,'os',system),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task','--cloud']),mock.patch.object(wrapper.subprocess,'run',side_effect=login),mock.patch.object(wrapper,'run_terminal',side_effect=execute):
            with self.assertRaises(RelayRecorded):wrapper.main()

    @unittest.skipUnless(os.name=='posix','Image entrypoint POSIX-only control')
    def test_signed_fixture_boundary_probe_precedes_auth_open_and_login(self):
        key=self.auth/'provider-key';key.write_bytes(b'sk-synthetic-pty-control');key.chmod(0o600)
        system=self.fake_os(key_allowed=True);seen=[]
        def controlled(argv,**options):
            if argv[0]=='/usr/local/libexec/anv-online-verify':
                self.assertEqual(argv,['/usr/local/libexec/anv-online-verify','--online-boundaries-only'])
                self.assertEqual(system.opened,[],'Provider key was opened before fixture probe')
                self.assertEqual(system.writes,[(1,b'\n')],'Receipt must begin on a new owner-output line')
                self.assertEqual(options['stdin'],subprocess.DEVNULL)
                self.assertEqual(options['timeout'],15);self.assertTrue(options['close_fds'])
                self.environment_is_closed_and_sibling(options['env']);seen.append('boundary')
            else:
                self.assertEqual(argv,[wrapper.CODEX,'login','--with-api-key'])
                self.assertEqual(seen,['boundary']);seen.append('login')
            return SimpleNamespace(returncode=0)
        def relay(argv,env):
            self.assertEqual(seen,['boundary','login'])
            self.assertEqual(argv[-2:],['--','Repair only the public calculator.'])
            self.assertNotIn(wrapper.ACCEPTANCE_PREFIX,str(argv))
            self.environment_is_closed_and_sibling(env)
            with self.assertRaises(OSError):os.fstat(system.opened[0])
            return 0
        with mock.patch.object(wrapper,'AUTH',self.owned),mock.patch.object(wrapper,'KEY',key),mock.patch.object(wrapper,'os',system),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task',wrapper.ACCEPTANCE_PREFIX+'Repair only the public calculator.']),mock.patch.object(wrapper.subprocess,'run',side_effect=controlled),mock.patch.object(wrapper,'run_terminal',side_effect=relay):
            self.assertEqual(wrapper.main(),0)

    @unittest.skipUnless(os.name=='posix','Image entrypoint POSIX-only control')
    def test_failed_boundary_probe_never_opens_key_or_starts_login_or_agent(self):
        system=self.fake_os(key_allowed=False)
        with mock.patch.object(wrapper,'AUTH',self.owned),mock.patch.object(wrapper,'os',system),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task',wrapper.ACCEPTANCE_PREFIX+'Repair only the public calculator.']),mock.patch.object(wrapper.subprocess,'run',return_value=SimpleNamespace(returncode=1)) as probe,mock.patch.object(wrapper,'run_terminal') as relay:
            self.assertEqual(wrapper.main(),77)
            self.assertEqual(probe.call_count,1);relay.assert_not_called()
        self.assertEqual(system.opened,[])

    @unittest.skipUnless(os.name=='posix','Image entrypoint POSIX-only control')
    def test_first_boundary_receipt_is_framed_after_owner_utf8_enrollment(self):
        import json
        from online_agent_acceptance import boundary_path_facts
        system=self.fake_os(key_allowed=False)
        captured=bytearray(b'\x1b%G')
        facts={'kind':'anv-boundary-path-facts-1','posix_direct_open_denials':3,
               'windows_paths_as_data':0,'win32_open_performed':False,'common_share_anchors_checked':0}
        def output(fd,data):
            self.assertEqual((fd,data),(1,b'\n'));captured.extend(data);return len(data)
        def probe(argv,**options):
            self.assertEqual(captured,b'\x1b%G\n')
            captured.extend(b'ANV_BOUNDARY_PATH_FACTS '+json.dumps(facts,separators=(',',':')).encode()+b'\n')
            return SimpleNamespace(returncode=1)  # Stop before any account/SDK handling.
        with mock.patch.object(wrapper,'AUTH',self.owned),mock.patch.object(wrapper,'os',system),mock.patch.object(system,'write',side_effect=output),mock.patch.object(wrapper.Path,'cwd',return_value=Path('/work')),mock.patch.object(wrapper.sys,'argv',['wrapper','--task',wrapper.ACCEPTANCE_PREFIX+'Repair public calculator.']),mock.patch.object(wrapper.subprocess,'run',side_effect=probe):
            self.assertEqual(wrapper.main(),77)
        self.assertEqual(boundary_path_facts(bytes(captured),['/synthetic/config.env','/synthetic/vault.bin','/synthetic/unlock.key'],'linux'),facts)
        self.assertEqual(system.opened,[])

    @unittest.skipUnless(os.name=='posix','Authored isolated PTY program control')
    def test_authored_capability_program_real_pty_input_geometry_and_restore(self):
        import fcntl,pty,struct,termios
        master,slave=pty.openpty();child=None
        try:
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
            before=termios.tcgetattr(slave);os.set_blocking(master,False)
            child=subprocess.Popen([sys.executable,'-I','-c',wrapper.TTY_CONTROL],stdin=slave,stdout=slave,stderr=slave,
                                   close_fds=True,start_new_session=True,
                                   env={'PATH':os.defpath,'HOME':str(self.root),'LANG':'C.UTF-8'})
            seen=bytearray();sent=False;deadline=time.monotonic()+5
            with selectors.DefaultSelector() as ready:
                ready.register(master,selectors.EVENT_READ)
                while b'ANV_ONLINE_TTY_CAPABILITY_PASS\n' not in seen:
                    self.assertLess(time.monotonic(),deadline,'Authored control deadline')
                    for _ in ready.select(.05):
                        try:part=os.read(master,8192)
                        except BlockingIOError:continue
                        self.assertTrue(part);seen.extend(part);self.assertLessEqual(len(seen),8192)
                    if not sent and b'ANV_ONLINE_TTY_CAPABILITY_READY\n' in seen:
                        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',40,100,0,0))
                        self.assertEqual(os.write(master,b'x\n'),2);sent=True
            self.assertEqual(child.wait(timeout=2),0)
            self.assertEqual(bytes(seen),b'ANV_ONLINE_TTY_CAPABILITY_READY\nANV_ONLINE_TTY_CAPABILITY_PASS\n')
            self.assertEqual(termios.tcgetattr(slave),before)
        finally:
            if child is not None and child.poll() is None:child.kill();child.wait(timeout=2)
            os.close(master);os.close(slave)


if __name__=='__main__':unittest.main()
