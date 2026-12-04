"""Inert OpenSSH deployment controls; no account/daemon/provider operation."""
import base64
import json
import os
from pathlib import Path
import signal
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
              '/run/anv-ssh-synthetic/authorized_keys','/run/anv-ssh-synthetic/forced-worker').decode()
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

    def test_unknown_or_active_children_retain_account_and_files_without_signals(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.started=True;owned.closed=False;owned.server=mock.Mock(pid=123,returncode=None)
        owned.server.poll.return_value=None
        owned.entry=SimpleNamespace(pw_uid=23456)
        owned.admin=mock.Mock()
        with mock.patch.object(fixture,'children',return_value={123,456}),mock.patch.object(fixture.time,'monotonic',side_effect=[0,20]),mock.patch.object(fixture.signal,'pidfd_send_signal') as send:
            with self.assertRaisesRegex(RuntimeError,'Active/unknown'):
                owned.close()
        send.assert_not_called();owned.admin.assert_not_called();owned.server.wait.assert_not_called()
        self.assertFalse(owned.closed)

    def test_changed_account_identity_after_known_listener_join_cannot_delete_account(self):
        owned=fixture.OpenSSHWorker.__new__(fixture.OpenSSHWorker)
        owned.started=True;owned.closed=False;owned.pidfd=42;owned.user='anvssh0123456789abcdef'
        owned.server=mock.Mock(pid=123,returncode=0);owned.server.poll.return_value=None
        owned.entry=SimpleNamespace(pw_uid=23456,pw_gid=23456)
        owned.admin=mock.Mock()
        with mock.patch.object(fixture,'children',side_effect=[{123},set(),set()]),mock.patch.object(fixture,'account_has_process',return_value=False),mock.patch.object(fixture.pwd,'getpwnam',return_value='different-account'),mock.patch.object(fixture.grp,'getgrnam',return_value=SimpleNamespace(gr_gid=23456,gr_mem=[])),mock.patch.object(fixture.signal,'pidfd_send_signal') as send:
            with self.assertRaisesRegex(RuntimeError,'Service identity changed'):
                owned.close()
        send.assert_called_once_with(42,signal.SIGTERM)
        owned.admin.assert_not_called();self.assertFalse(owned.closed)

    def test_fixture_reader_does_not_accept_hardlinks_or_mutate_original(self):
        with tempfile.TemporaryDirectory(prefix='anv-openssh-inert-') as temporary:
            original=Path(temporary)/'public';original.write_bytes(b'public synthetic bytes\n')
            self.assertEqual(fixture.read_regular(original)[0],b'public synthetic bytes\n')
            os.link(original,Path(temporary)/'alias')
            with self.assertRaises(ValueError):fixture.read_regular(original)
            self.assertEqual(original.read_bytes(),b'public synthetic bytes\n')


if __name__=='__main__':unittest.main()
