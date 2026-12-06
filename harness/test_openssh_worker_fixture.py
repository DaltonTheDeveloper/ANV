"""Inert OpenSSH deployment controls; no account/daemon/provider operation."""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import openssh_worker_fixture as fixture


class OpenSSHDeploymentControls(unittest.TestCase):
    def test_pre_auth_receipt_requires_pins_exact_callback_and_no_authority(self):
        profile='a'*64;image='sha256:'+'b'*64;policy='c'*64
        proof={'kind':'anv-agent-ready-probe-1','marker':'ANV_OPENSSH_CAPABILITY_REACHED_ONLY',
               'classification':'PINNED_SSH_SAME_CONNECTION_CAPABILITY_REACHED_ONLY',
               'profile_sha256':profile,'policy_sha256':policy,'image':image,'connection_nonce':'d'*32,
               'auth_callback_count':1,'same_connection_capability_reached':True,'run_agent_refused':True,
               'caller_context_alive':True,'local_binding_current':True,'provider_auth_supplied':False,
               'public_request_sent':False,'agent_executed':False,'result_authority':False,
               'cleanup_authority':False,'full_product_completion':False}
        encode=lambda value:json.dumps(value,separators=(',',':')).encode()+b'\n'
        self.assertEqual(fixture.validate_ready_receipt(encode(proof),profile,image,policy),proof)
        for name,value in [('auth_callback_count',True),('auth_callback_count',2),('provider_auth_supplied',True),
                           ('cleanup_authority',True),('same_connection_capability_reached',False),
                           ('image','sha256:'+'f'*64),('profile_sha256','f'*64),('connection_nonce','unknown'),
                           ('extra_field','not-allowed')]:
            with self.subTest(field=name),self.assertRaises(ValueError):
                fixture.validate_ready_receipt(encode(proof|{name:value}),profile,image,policy)
        duplicated=encode(proof).replace(b'{',b'{"auth_callback_count":1,',1)
        with self.assertRaises(ValueError):fixture.validate_ready_receipt(duplicated,profile,image,policy)

    def test_only_canonical_ed25519_public_key_enters_worker(self):
        wire=b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'+bytes(32)
        public=b'ssh-ed25519 '+base64.b64encode(wire)
        self.assertEqual(fixture.canonical_public_key(public+b'\n'),public)
        for invalid in [b'private-key',public+b' injected-option',public+b'\ncommand=evil',
                        public.replace(b'ssh-ed25519 ',b'ssh-rsa '),b'ssh-ed25519 eA==']:
            with self.subTest(kind=invalid[:15]),self.assertRaises(ValueError):
                fixture.canonical_public_key(invalid)

    def test_forced_command_and_sudoers_have_one_literal_worker_intent(self):
        binary='/var/lib/anv-online-worker-synthetic_123/anv'
        forced=fixture.force_command(binary,'/usr/bin/sudo').decode()
        self.assertIn('[ "${SSH_ORIGINAL_COMMAND-}" = '+repr(fixture.WORKER_COMMAND)+' ] || exit 126',forced)
        self.assertEqual(forced.splitlines()[-1],f'exec /usr/bin/sudo -n -- {binary} remote-worker /etc/anv/remote-worker.json')
        sudoers=fixture.sudoers_text('anvssh0123456789abcdef',binary).decode().splitlines()
        self.assertEqual(len(sudoers),2)
        self.assertEqual(sudoers[1],f'anvssh0123456789abcdef ALL=(root) NOPASSWD: {binary} remote-worker /etc/anv/remote-worker.json')
        self.assertNotIn('*','\n'.join(sudoers))
        for invalid in ['/tmp/owner/anv',binary+';id',binary+'\n/other']:
            with self.assertRaises(ValueError):fixture.force_command(invalid,'/usr/bin/sudo')
        with self.assertRaises(ValueError):fixture.sudoers_text('existing-user',binary)

    def test_daemon_is_explicit_loopback_key_only_no_forwarding_or_startup_hooks(self):
        raw=fixture.sshd_configuration('anvssh0123456789abcdef',22222,
              '/var/lib/anv-online-worker-synthetic/key','/var/lib/anv-online-worker-synthetic/pid',
              '/var/lib/anv-ssh-synthetic/authorized_keys','/var/lib/anv-ssh-synthetic/forced-worker').decode()
        observed=dict(line.split(' ',1) for line in raw.splitlines())
        for name,value in {'AddressFamily':'inet','ListenAddress':'127.0.0.1','PermitRootLogin':'no',
                           'AuthenticationMethods':'publickey','PasswordAuthentication':'no',
                           'KbdInteractiveAuthentication':'no','PermitUserEnvironment':'no','PermitUserRC':'no',
                           'DisableForwarding':'yes','AllowTcpForwarding':'no','AllowAgentForwarding':'no',
                           'AllowStreamLocalForwarding':'no','X11Forwarding':'no','PermitTTY':'no',
                           'PermitTunnel':'no','UsePAM':'yes','StrictModes':'yes'}.items():
            self.assertEqual(observed[name],value)
        self.assertEqual(observed['AllowUsers'],'anvssh0123456789abcdef')
        self.assertNotIn('Include',observed)
        self.assertNotIn('AcceptEnv',observed)
        for value in ['0.0.0.0','PermitRootLogin yes','PasswordAuthentication yes']:
            self.assertNotIn(value,raw)

    def execution_fixture(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.user='anvssh0123456789abcdef'
        owned.public=fixture.public_service_directory(owned.user)
        owned.binary=Path('/var/lib/anv-online-worker-synthetic/anv')
        script=owned.public/'forced-worker'
        raw=fixture.force_command(owned.binary,'/usr/bin/sudo')
        binary=b'inert public worker bytes'
        identity=(42,123,stat.S_IFREG|0o555,0,0,1,len(raw),1,2)
        held=(42,456,stat.S_IFREG|0o555,0,0,1,len(binary),1,2)
        owned.owned={script:identity};owned.binary_identity=held
        owned.binary_sha=hashlib.sha256(binary).hexdigest()
        owned.entry=SimpleNamespace(pw_name=owned.user,pw_uid=23456,pw_gid=23456,pw_dir=str(owned.public),pw_shell='/bin/sh')
        return owned,script,raw,identity,binary,held

    def test_public_entry_uses_one_fresh_varlib_namespace_without_private_or_run_fallback(self):
        user='anvssh0123456789abcdef'
        self.assertEqual(fixture.public_service_directory(user),Path('/var/lib/anv-ssh-0123456789abcdef'))
        for invalid in ['root','anvssh0123456789abcdef/../../run','anvssh0123456789abcdeg']:
            with self.subTest(user=invalid),self.assertRaises(ValueError):fixture.public_service_directory(invalid)

    def test_exact_entry_exec_probe_is_nonroot_group_cleared_nnp_no_original_command_and_bounded(self):
        owned,script,raw,identity,binary,held=self.execution_fixture()
        records=[(raw,identity),(binary,held),(raw,identity),(binary,held)]
        with mock.patch.object(fixture,'protected_directory') as protected, \
             mock.patch.object(fixture,'read_regular',side_effect=records), \
             mock.patch.object(fixture.os,'statvfs',return_value=SimpleNamespace(f_flag=0)), \
             mock.patch.object(fixture,'bounded_native_run',return_value=(126,{'stdout':b'','stderr':b''})) as run:
            owned._entry_exec_preflight(script)
        argv,env=run.call_args.args
        self.assertEqual(argv[:7],['/usr/bin/setpriv','--reuid=23456','--regid=23456','--clear-groups','--no-new-privs','--','/usr/bin/env'])
        self.assertEqual(argv[7:],['-i','--chdir='+str(owned.public),'PATH=/usr/bin:/bin','HOME='+str(owned.public),'LC_ALL=C',str(script)])
        self.assertNotIn('/bin/sh',argv)
        self.assertEqual(env,{'PATH':'/usr/bin:/bin','HOME':str(owned.public),'LC_ALL':'C'})
        self.assertEqual(run.call_args.kwargs,{'timeout':5,'limit':4096})
        self.assertEqual(protected.call_args_list,[mock.call(owned.public,0o755),mock.call(owned.public,0o755)])

    def test_exec_probe_refuses_noexec_wrong_device_custody_or_stderr_without_retry(self):
        for case in ['noexec','device','script-bytes','script-identity','binary-identity','root-service','stdout','stderr','wrong-exit','changed-after']:
            with self.subTest(case=case):
                owned,script,raw,identity,binary,held=self.execution_fixture()
                first=raw if case!='script-bytes' else raw+b'changed'
                initial=identity if case!='script-identity' else (42,789,*identity[2:])
                current=held if case!='binary-identity' else (42,789,*held[2:])
                if case=='device':
                    owned.binary_identity=(43,*held[1:]);current=owned.binary_identity
                if case=='root-service':owned.entry.pw_uid=0
                records=[(first,initial),(binary,current),
                         (raw+b'changed' if case=='changed-after' else raw,identity),(binary,held)]
                streams={'stdout':b'output' if case=='stdout' else b'','stderr':b'private synthetic warning' if case=='stderr' else b''}
                with mock.patch.object(fixture,'protected_directory'), \
                     mock.patch.object(fixture,'read_regular',side_effect=records), \
                     mock.patch.object(fixture.os,'statvfs',return_value=SimpleNamespace(f_flag=os.ST_NOEXEC if case=='noexec' else 0)), \
                     mock.patch.object(fixture,'bounded_native_run',return_value=(0 if case=='wrong-exit' else 126,streams)) as run, \
                     self.assertRaises((ValueError,RuntimeError)):
                    owned._entry_exec_preflight(script)
                self.assertLessEqual(run.call_count,1)
                if case in ['noexec','device','script-bytes','script-identity','binary-identity','root-service']:
                    run.assert_not_called()

    def test_native_tool_original_namespace_or_resolved_owner_must_stay_protected(self):
        with self.assertRaises(ValueError):fixture.protected_native_tool('/tmp/untrusted/setpriv')
        with mock.patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=1000)), \
             self.assertRaisesRegex(ValueError,'Root-controlled native tool namespace'):
            fixture.protected_native_tool('/usr/bin/setpriv')

    def test_unknown_or_active_children_retain_account_and_files_without_signals(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.started=True;owned.closed=False;owned.server=mock.Mock(pid=123,returncode=None)
        owned.subreaper=(object(),0);owned._supervisor_pid=os.getpid()
        owned.server.poll.return_value=None
        owned.entry=SimpleNamespace(pw_uid=23456)
        owned.admin=mock.Mock()
        with mock.patch.object(fixture,'children',return_value={123,456}),mock.patch.object(fixture.time,'monotonic',side_effect=[0,20]),mock.patch.object(fixture.signal,'pidfd_send_signal') as send,mock.patch.object(owned,'_join_terminal_children',return_value=0):
            with self.assertRaisesRegex(RuntimeError,'Active/unknown'):
                owned.close()
        send.assert_not_called();owned.admin.assert_not_called();owned.server.wait.assert_not_called()
        self.assertFalse(owned.closed)
        self.assertEqual(owned.close_stage,'quiesce-fixture-children')

    def test_changed_account_identity_after_known_listener_join_cannot_delete_account(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.started=True;owned.closed=False;owned.pidfd=42;owned.user='anvssh0123456789abcdef'
        owned.subreaper=(object(),0);owned._supervisor_pid=os.getpid()
        owned.server=mock.Mock(pid=123,returncode=0);owned.server.poll.return_value=None
        owned.entry=SimpleNamespace(pw_uid=23456,pw_gid=23456)
        owned.admin=mock.Mock()
        with mock.patch.object(fixture,'children',side_effect=[{123},set(),set()]),mock.patch.object(fixture,'account_has_process',return_value=False),mock.patch.object(fixture.pwd,'getpwnam',return_value='different-account'),mock.patch.object(fixture.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=23456,gr_mem=[])),mock.patch.object(fixture.signal,'pidfd_send_signal') as send:
            with self.assertRaisesRegex(RuntimeError,'Service identity changed'):
                owned.close()
        send.assert_called_once_with(42,signal.SIGTERM)
        owned.admin.assert_not_called();self.assertFalse(owned.closed)
        self.assertEqual(owned.close_stage,'service-identity')

    def test_close_requires_original_supervisor_even_without_extra_children(self):
        for scope,supervisor in [(None,os.getpid()),((object(),0),os.getpid()+1)]:
            owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
            owned.started=True;owned.closed=False;owned.subreaper=scope;owned._supervisor_pid=supervisor
            owned.server=mock.Mock(pid=123,returncode=None);owned.admin=mock.Mock()
            with mock.patch.object(fixture,'children',return_value={123}) as observed,mock.patch.object(fixture.signal,'pidfd_send_signal') as send,self.assertRaisesRegex(RuntimeError,'supervision scope unknown'):
                owned.close()
            owned.server.poll.assert_not_called();owned.server.wait.assert_not_called()
            observed.assert_not_called();send.assert_not_called();owned.admin.assert_not_called()
            self.assertFalse(owned.closed)

    def test_terminal_child_join_is_exact_pidfd_only_and_never_signals_live_children(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.server=SimpleNamespace(pid=123);owned.subreaper=(object(),0)
        owned._supervisor_pid=os.getpid()
        event=lambda **changes:SimpleNamespace(**(dict(si_pid=456,si_signo=signal.SIGCHLD,
            si_code=os.CLD_EXITED,si_status=7,si_uid=os.getuid())|changes))
        modes={'terminal':[event(),event()], 'live':[None], 'nonchild':ChildProcessError(),
               'wrong-pid':[event(si_pid=457)], 'stopped':[event(si_code=os.CLD_STOPPED)],
               'wrong-signal':[event(si_signo=signal.SIGUSR1)],
               'changed-status':[event(),event(si_status=8)], 'lost-event':[event(),None]}
        for mode,events in modes.items():
            with self.subTest(mode=mode),mock.patch.object(fixture.os,'pidfd_open',return_value=42) as opened,mock.patch.object(fixture.os,'waitid',side_effect=events) as wait,mock.patch.object(fixture.os,'close') as closed,mock.patch.object(fixture.signal,'pidfd_send_signal') as send,mock.patch.object(fixture.os,'waitpid') as broad_wait:
                if mode in {'terminal','live'}:
                    self.assertEqual(owned._join_terminal_children({123,456}),int(mode=='terminal'))
                else:
                    with self.assertRaises((RuntimeError,ChildProcessError)):
                        owned._join_terminal_children({123,456})
                opened.assert_called_once_with(456,0);closed.assert_called_once_with(42)
                self.assertEqual(wait.call_args_list[0],mock.call(os.P_PIDFD,42,os.WEXITED|os.WNOHANG|os.WNOWAIT))
                self.assertLessEqual(wait.call_count,2)
                if wait.call_count==2:
                    self.assertEqual(wait.call_args_list[1],mock.call(os.P_PIDFD,42,os.WEXITED|os.WNOHANG))
                broad_wait.assert_not_called();send.assert_not_called()
        for supervisor,observed,scope in [(os.getpid()+1,{123,456},(object(),0)),
                                          (os.getpid(),{456},(object(),0)),(os.getpid(),{123,456},None)]:
            owned._supervisor_pid=supervisor;owned.subreaper=scope
            with mock.patch.object(fixture.os,'pidfd_open') as opened,self.assertRaises(RuntimeError):
                owned._join_terminal_children(observed)
            opened.assert_not_called()
        owned._supervisor_pid=os.getpid();owned.subreaper=(object(),0)
        with mock.patch.object(fixture.os,'pidfd_open',return_value=42),mock.patch.object(fixture.os,'waitid',return_value=None),mock.patch.object(fixture.os,'close',side_effect=OSError('synthetic close fault')),self.assertRaises(OSError):
            owned._join_terminal_children({123,456})

    @unittest.skipUnless(hasattr(os,'fork') and hasattr(os,'P_PIDFD'),'native own-child pidfd wait required')
    def test_actual_owned_child_live_then_terminal_pidfd_join(self):
        # This tests only an original own child's kernel wait boundary, not SSH,
        # subreaper ancestry, account cleanup or backend retirement authority.
        read_fd,write_fd=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(write_fd)
            try:os.read(read_fd,1)
            finally:os._exit(7)
        os.close(read_fd)
        fd=None;reaped=False
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.server=SimpleNamespace(pid=os.getpid());owned.subreaper=(object(),0)
        owned._supervisor_pid=os.getpid()
        try:
            fd=os.pidfd_open(pid,0)
            self.assertEqual(owned._join_terminal_children({owned.server.pid,pid}),0)
            os.write(write_fd,b'x');os.close(write_fd);write_fd=None
            poll=select.poll();poll.register(fd,select.POLLIN)
            self.assertEqual(poll.poll(2000),[(fd,select.POLLIN)])
            self.assertEqual(owned._join_terminal_children({owned.server.pid,pid}),1)
            reaped=True
            with self.assertRaises(ChildProcessError):os.waitid(os.P_PIDFD,fd,os.WEXITED|os.WNOHANG)
        finally:
            if write_fd is not None:os.close(write_fd)
            if not reaped:os.waitpid(pid,0)  # Only this test's exact original child.
            if fd is not None:os.close(fd)

    @unittest.skipUnless(hasattr(os,'P_PIDFD'),'native pidfd wait required')
    def test_actual_nonchild_pidfd_refuses_without_consuming_or_signaling(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.server=SimpleNamespace(pid=os.getppid());owned.subreaper=(object(),0)
        owned._supervisor_pid=os.getpid()
        with mock.patch.object(fixture.os,'waitid',wraps=os.waitid) as wait,mock.patch.object(fixture.os,'close',wraps=os.close) as close,mock.patch.object(fixture.signal,'pidfd_send_signal') as send:
            with self.assertRaises(ChildProcessError):
                owned._join_terminal_children({owned.server.pid,os.getpid()})
        self.assertEqual(wait.call_count,1);self.assertEqual(close.call_count,1)
        send.assert_not_called()

    def test_terminal_join_refreshes_original_quiescence_before_any_listener_signal(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.started=True;owned.closed=False;owned.pidfd=42;owned.subreaper=(object(),0)
        owned._supervisor_pid=os.getpid();owned.server=mock.Mock(pid=123,returncode=None)
        owned.server.poll.return_value=None;owned.entry=SimpleNamespace(pw_uid=23456)
        owned.admin=mock.Mock()
        terminal=SimpleNamespace(si_pid=456,si_signo=signal.SIGCHLD,si_code=os.CLD_EXITED,si_status=1,si_uid=0)
        # Even a successfully joined terminal child is not permission to signal
        # the listener: the fresh child set now contains another live child.
        with mock.patch.object(fixture,'children',side_effect=[{123,456},{123,789}]) as observed,mock.patch.object(fixture.os,'pidfd_open',return_value=43),mock.patch.object(fixture.os,'waitid',return_value=terminal) as wait,mock.patch.object(fixture.os,'close'),mock.patch.object(fixture.time,'monotonic',side_effect=[0,20]),mock.patch.object(fixture.signal,'pidfd_send_signal') as send:
            with self.assertRaisesRegex(RuntimeError,'Active/unknown'):
                owned.close()
        self.assertEqual(observed.call_count,2);self.assertEqual(wait.call_count,2)
        send.assert_not_called();owned.admin.assert_not_called();owned.server.wait.assert_not_called()
        self.assertFalse(owned.closed)

    def test_join_diagnostics_count_states_and_roles_without_pids_or_private_text(self):
        parent,listener,zombie,worker,outside,unreadable=range(876543210,876543216)
        service=987654321
        def descendants(pid):
            return {parent:{listener,zombie},listener:{worker},worker:set()}[pid]
        def observed(pid):
            if pid==unreadable:raise PermissionError('/private/DO_NOT_PUBLISH canary')
            return ({listener:'running',zombie:'zombie',worker:'sleeping',outside:'sleeping'}[pid],
                    (service,)*4 if pid in {worker,outside} else (0,)*4)
        rows=[SimpleNamespace(name=str(pid)) for pid in [listener,zombie,worker,outside,unreadable]]
        with mock.patch.object(fixture.os,'getpid',return_value=parent),mock.patch.object(fixture,'children',side_effect=descendants),mock.patch.object(fixture,'process_info',side_effect=observed),mock.patch.object(fixture.os,'scandir',return_value=rows):
            facts=fixture.join_process_observations(listener,service)
        self.assertEqual(facts['fixture_direct']['states']['zombie'],1)
        self.assertEqual(facts['fixture_direct']['uid_roles']['root'],2)
        self.assertEqual(facts['service_account']['count'],2)
        self.assertEqual(facts['service_account']['relation_counts'],{'fixture_direct':0,'listener_subtree':1,'outside_observed_tree':1})
        self.assertEqual(facts['service_account']['service_uid_fields'],{'real':2,'effective':2,'saved':2,'filesystem':2})
        self.assertEqual(facts['service_account']['unreadable_entries'],1)
        self.assertFalse(facts['service_account']['snapshot_complete'])
        raw=json.dumps(facts)
        for private in [*map(str,[parent,listener,zombie,worker,outside,unreadable,service]),'/private/','DO_NOT_PUBLISH']:
            self.assertNotIn(private,raw)

    def test_missing_observations_are_unavailable_not_zero_or_cleanup_authority(self):
        with mock.patch.object(fixture,'children',side_effect=FileNotFoundError('/private/DO_NOT_PUBLISH')),mock.patch.object(fixture.os,'scandir',return_value=[]):
            facts=fixture.join_process_observations(123,456)
        for name in ['fixture_direct','listener_direct','listener_descendants']:
            self.assertFalse(facts[name]['available']);self.assertFalse(facts[name]['snapshot_complete'])
            self.assertIsNone(facts[name]['count']);self.assertEqual(facts[name]['error'],'not-found')
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.server=SimpleNamespace(pid=123,returncode=None);owned.entry=SimpleNamespace(pw_uid=456)
        owned.close_stage='/private/UNREVIEWED_STAGE'
        with mock.patch.object(fixture,'join_process_observations',return_value=facts):
            receipt=owned.join_failure_receipt()
        self.assertEqual(receipt['failure_stage'],'unknown-stage')
        self.assertTrue(receipt['observation_only']);self.assertTrue(receipt['remaining_resources_retained'])
        for name in ['cleanup_authority','result_authority','full_product_completion']:
            self.assertIs(receipt[name],False)
        self.assertNotIn('active',receipt);self.assertNotIn('listener_joined',receipt)
        self.assertNotIn('/private/',json.dumps(receipt))

    def test_fixture_reader_does_not_accept_hardlinks_or_mutate_original(self):
        with tempfile.TemporaryDirectory(prefix='anv-openssh-inert-') as temporary:
            original=Path(temporary)/'public';original.write_bytes(b'public synthetic bytes\n')
            self.assertEqual(fixture.read_regular(original)[0],b'public synthetic bytes\n')
            os.link(original,Path(temporary)/'alias')
            with self.assertRaises(ValueError):fixture.read_regular(original)
            self.assertEqual(original.read_bytes(),b'public synthetic bytes\n')


if __name__=='__main__':unittest.main()
