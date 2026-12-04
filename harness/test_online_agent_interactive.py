"""Ordinary Linux owned-PTY controls using authored synthetic CLI programs only.

These tests never execute ANV, a provider SDK/model, or returned project code.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parent))
if sys.platform=='linux':
    import online_agent_interactive as interactive
else:
    interactive=None


@unittest.skipUnless(interactive is not None and hasattr(os,'geteuid') and os.geteuid()!=0,
                     'Ordinary native Linux owned-PTY control required')
class InteractiveOwnerActuatorTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-owner-interactive-control-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name);self.output=self.root/'evidence';self.output.mkdir(mode=0o700)
        self.adapter=interactive.InteractiveCodexAcceptance(self.output,interactive.PREFIX+'Repair the fixed public calculator only.')
        self.binary=self.root/'authored-synthetic-cli';self.intent=self.root/'public-intent.json'
        self.patch=self.root/'uncreated.patch'
        self.arguments=['--remote-worker',str(self.root/'absent-remote.json'),'a'*64,
                        'agent-work-pty',str(self.root/'absent-agent.json'),'b'*64,
                        'project-work-changes-pty',str(self.root/'absent-owner.pub'),
                        str(self.root/'absent-snapshot'),'c'*64,'sha256:'+'d'*64,
                        str(self.root/'absent-change-plan.json'),'e'*64,str(self.patch)]
        self.save_intent()
        self.environment=interactive.native_env(self.output,{})

    def save_intent(self,kind=None):
        raw=json.dumps({'version':1,'kind':kind or interactive.KIND,'args':self.arguments},separators=(',',':')).encode()
        self.intent.write_bytes(raw);self.intent.chmod(0o600)
        self.argv=[str(self.binary),'work-run',str(self.intent),hashlib.sha256(raw).hexdigest()]

    def synthetic(self,*,controls=1,restore=True,change_flags=False,marker=True,flood=False):
        # This known fixture is authored here; it is not model-returned code.
        body=f'''import fcntl,os,termios,time,tty
assert all(os.isatty(fd) for fd in (0,1))
assert os.getsid(0)==os.getpid() and os.tcgetpgrp(0)==os.getpgrp()
assert 'OPENAI_API_KEY' not in os.environ and 'CODEX_API_KEY' not in os.environ
before=termios.tcgetattr(0)
flags=fcntl.fcntl(0,fcntl.F_GETFL)
try:
    tty.setraw(0)
    os.write(2,b'synthetic protected CLI diagnostics\\n')
    if {flood!r}:os.write(1,b'x'*(2*{interactive.LIMIT}))
    if {marker!r}:os.write(1,{self.adapter.marker!r}+b'\\r\\n')
    for _ in range({controls}):assert os.read(0,1)==b'\\x03'
    if not {marker!r}:time.sleep(30)
finally:
    if {restore!r}:termios.tcsetattr(0,termios.TCSANOW,before)
    if {change_flags!r}:fcntl.fcntl(0,fcntl.F_SETFL,flags|os.O_NONBLOCK)
'''
        self.binary.write_text('#!'+sys.executable+'\n'+body);self.binary.chmod(0o700)

    def assert_closed(self,facts):
        expected={'kind','outcome','failure_stage','command_exit_code','exit_controls_sent','terminal_bytes','stderr_bytes',
                  *interactive.FLAGS,*interactive.AUTHORITY}
        self.assertEqual(set(facts),expected)
        self.assertIn(facts['failure_stage'],interactive.STAGES)
        for key in interactive.AUTHORITY:self.assertIs(facts[key],False)
        raw=json.dumps(facts).encode()
        for private in [str(self.root).encode(),self.adapter.marker,b'synthetic protected CLI diagnostics']:
            self.assertNotIn(private,raw)

    def test_marker_only_actuates_real_ctty_input_eof_wait_and_restore_never_patch_authority(self):
        self.synthetic()
        with mock.patch.dict(os.environ,{'OPENAI_API_KEY':'synthetic-host-key-not-forwarded'}):
            code,streams=self.adapter.run(self.argv,self.environment,3)
        self.assertEqual(code,0);self.assertIn(self.adapter.marker,streams['stdout'])
        self.assertEqual(streams['stderr'],b'synthetic protected CLI diagnostics\n')
        facts=self.adapter.last_session;self.assert_closed(facts)
        self.assertEqual(facts['outcome'],'joined-restored');self.assertEqual(facts['exit_controls_sent'],1)
        for key in interactive.FLAGS:self.assertIs(facts[key],True,key)
        self.assertNotIn(self.adapter.marker,self.adapter.task.encode(),'Literal prompt must not contain its whole actuator trigger')
        self.assertFalse(self.patch.exists(),'UI marker must not manufacture an application patch')
        self.assertEqual(facts['terminal_bytes'],len(streams['stdout']));self.assertEqual(facts['stderr_bytes'],len(streams['stderr']))

    def test_at_most_two_raw_exit_controls_and_single_use(self):
        self.synthetic(controls=2)
        code,_=self.adapter.run(self.argv,self.environment,3)
        self.assertEqual(code,0);self.assertEqual(self.adapter.last_session['exit_controls_sent'],2)
        with self.assertRaises(interactive.InteractiveSessionError):self.adapter.run(self.argv,self.environment,3)
        self.assert_closed(self.adapter.last_session)

    def test_failed_kernel_termios_restore_withholds_control_qualification(self):
        self.synthetic(restore=False)
        with self.assertRaises(interactive.InteractiveSessionError) as raised:self.adapter.run(self.argv,self.environment,3)
        facts=raised.exception.facts;self.assert_closed(facts)
        self.assertFalse(facts['termios_restored']);self.assertEqual(facts['outcome'],'refused')
        for channel in ['stdout','stderr']:
            path=self.output/('private-interactive-refused.'+channel)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)

    def test_shared_stdio_flag_drift_refuses_even_if_child_exits_zero(self):
        self.synthetic(change_flags=True)
        with self.assertRaises(interactive.InteractiveSessionError) as raised:self.adapter.run(self.argv,self.environment,3)
        self.assertFalse(raised.exception.facts['stdio_flags_restored'])
        self.assertEqual(raised.exception.facts['command_exit_code'],0)
        self.assert_closed(raised.exception.facts)

    def test_missing_marker_times_out_without_exit_input_or_cleanup_claim(self):
        self.synthetic(marker=False,controls=0)
        with self.assertRaises(interactive.InteractiveSessionError) as raised:self.adapter.run(self.argv,self.environment,.2)
        facts=raised.exception.facts;self.assert_closed(facts)
        self.assertFalse(facts['completion_marker_observed']);self.assertEqual(facts['exit_controls_sent'],0)
        self.assertTrue(facts['child_waited']);self.assertEqual(facts['outcome'],'refused')

    def test_capture_overflow_is_bounded_private_and_not_success(self):
        self.synthetic(flood=True)
        with self.assertRaises(interactive.InteractiveSessionError) as raised:self.adapter.run(self.argv,self.environment,3)
        facts=raised.exception.facts;self.assert_closed(facts)
        self.assertLessEqual(facts['terminal_bytes']+facts['stderr_bytes'],interactive.LIMIT)
        self.assertEqual(facts['failure_stage'],'capture')

    def test_finite_intent_and_host_key_environment_refuse_before_launch(self):
        self.save_intent('anv-online-reviewed-work-1')
        with mock.patch.object(interactive.subprocess,'Popen') as launch:
            with self.assertRaises(interactive.InteractiveSessionError):self.adapter.run(self.argv,self.environment,3)
            launch.assert_not_called()
        next_adapter=interactive.InteractiveCodexAcceptance(self.output,interactive.PREFIX+'Repair only calculator.')
        with mock.patch.object(interactive.subprocess,'Popen') as launch:
            with self.assertRaises(interactive.InteractiveSessionError):
                next_adapter.run(self.argv,self.environment|{'OPENAI_API_KEY':'never-forward-this'},3)
            launch.assert_not_called()
        self.assert_closed(next_adapter.last_session)

    def test_public_intent_never_opens_referenced_profiles_or_provider_data(self):
        saved=interactive._read_intent(self.intent,self.argv[3])
        self.assertEqual(hashlib.sha256(saved[0]).hexdigest(),self.argv[3])
        self.assertFalse((self.root/'absent-agent.json').exists())
        changed=dict(json.loads(saved[0]));changed['args']=list(changed['args']);changed['args'][3]='agent-work'
        self.intent.write_text(json.dumps(changed,separators=(',',':')))
        with self.assertRaises(ValueError):interactive._read_intent(self.intent,hashlib.sha256(self.intent.read_bytes()).hexdigest())


if __name__=='__main__':unittest.main()
