import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import run_online_owner_acceptance as launcher
import online_worker_fixture as worker


def joined():
    return {'classification':'ACTUAL_OPENSSH_OWNED_LISTENER_AND_SERVICE_CLOSED',
            'transport':'openssh-forced-command','active':0,'binary_sha256':'a'*64,
            'listener_joined':True,'unknown_or_adopted_children':False,
            'service_account_removed':True,'sudoers_removed':True,
            'fixture_modified_global_sshd_or_default_keys':False,
            'full_product_completion':False,'vm_or_no_share_qualification':False,
            'created_worker_config_removed':True}


class OwnerLauncherTests(unittest.TestCase):
    def test_owner_command_failure_is_closed_and_survives_later_join_failure(self):
        secret=b'sk-synthetic-private-command-output'
        for mode,exception in [('exit',AssertionError),('stderr',AssertionError),('bound',AssertionError),('timeout',subprocess.TimeoutExpired),('launch',OSError)]:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temp:
                output=Path(temp)
                argv=['/fixed/public-command','private-argv-'+secret.decode()]
                stdout,stderr=b'public-prefix',secret+b' /private/path'
                if mode=='bound':stdout=b'x'*((1<<20)+1)
                def run(actual,**kwargs):
                    self.assertEqual(actual,argv)
                    self.assertEqual(kwargs,{'cwd':worker.ROOT,'env':{'HOME':'/fixed/private/home'},
                        'user':os.getuid(),'group':os.getgid(),'extra_groups':[],
                        'stdin':subprocess.DEVNULL,'capture_output':True,'timeout':180,'close_fds':True})
                    if mode=='timeout':raise subprocess.TimeoutExpired(actual,180,output=stdout,stderr=stderr)
                    if mode=='launch':raise OSError(secret.decode()+' /private/exception')
                    return subprocess.CompletedProcess(actual,0 if mode=='stderr' else 7,stdout,stderr)
                with mock.patch.object(worker.subprocess,'run',side_effect=run),self.assertRaises(RuntimeError):
                    try:
                        with self.assertRaises(exception):
                            worker.run_owner_command(argv,stage='owner-capability-probe',output=output,
                                uid=os.getuid(),gid=os.getgid(),environment={'HOME':'/fixed/private/home'},timeout=180)
                    finally:raise RuntimeError('independent later join refusal')
                raw=(output/'public-owner-command-failure.json').read_bytes()
                value=json.loads(raw);launcher.verify_owner_command_failure(value)
                self.assertNotIn(secret,raw);self.assertNotIn(b'/private',raw)
                self.assertNotIn(b'private-argv',raw);self.assertEqual(value['stage'],'owner-capability-probe')
                for name in ['result_authority','cleanup_authority','actual_model_executed','full_product_completion']:
                    self.assertIs(value[name],False)
                if mode in ['bound','launch']:
                    self.assertFalse(value['capture_within_bound']);self.assertIsNone(value['stdout_sha256'])
                else:
                    self.assertEqual(value['stdout_sha256'],hashlib.sha256(stdout).hexdigest())
                    self.assertEqual(value['stderr_bytes'],len(stderr))

    def test_successful_owner_command_has_no_failure_or_authority_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)
            with mock.patch.object(worker.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'public-only',b'')):
                self.assertEqual(worker.run_owner_command(['/fixed/program'],stage='owner-pinned-profile',output=output,
                    uid=os.getuid(),gid=os.getgid(),environment={}),b'public-only')
            self.assertEqual(list(output.iterdir()),[])

    def test_parent_preserves_exact_failure_before_producer_or_diagnostic_rejection(self):
        owner_uid,owner_gid=os.getuid(),os.getgid()
        for mode in ['nonzero','timeout','log-bound','contradictory-zero','duplicate-private-key']:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temp:
                base=Path(temp)/'build';base.mkdir();public=Path(temp)/'public'
                (base/'image.id').write_text('sha256:'+'b'*64+'\n')
                (base/'preflight-policy.json').write_bytes(b'fixed-public-policy')
                saved=[]
                def run(argv,**kwargs):
                    output=base/'worker-capability';output.mkdir()
                    worker.owner_command_failure(output,owner_uid,owner_gid,'owner-capability-probe','exit-refused',9,b'public-prefix',b'private synthetic stderr')
                    path=output/'public-owner-command-failure.json'
                    if mode=='duplicate-private-key':
                        raw=path.read_bytes();path.write_bytes(raw.replace(b'"stage":',b'"stage":"sk-synthetic-hidden-in-duplicate-key","stage":',1))
                    saved.append(path.read_bytes())
                    kwargs['stderr'].write(b'x'*((1<<20)+1) if mode=='log-bound' else b'ANV_OWNER_FIXTURE_STAGE=owned-openssh-join\n')
                    if mode=='timeout':raise subprocess.TimeoutExpired(argv,900)
                    return subprocess.CompletedProcess(argv,0 if mode=='contradictory-zero' else 1)
                with mock.patch.object(sys,'argv',['launcher',str(base),str(public),'--capability-only']), \
                     mock.patch.object(sys,'platform','linux'), \
                     mock.patch.object(launcher.os,'getuid',return_value=1000), \
                     mock.patch.object(launcher.os,'getgid',return_value=1000), \
                     mock.patch.object(launcher.subprocess,'run',side_effect=run), \
                     self.assertRaises(AssertionError if mode=='duplicate-private-key' else SystemExit):
                    launcher.main()
                copied=public/'public-owner-command-failure.json'
                if mode=='duplicate-private-key':self.assertFalse(copied.exists())
                else:self.assertEqual(copied.read_bytes(),saved[0])
                self.assertFalse((public/'openssh-capability-outcomes.json').exists())
                self.assertFalse((public/'developer-outcomes.json').exists())

    def test_join_requires_all_exact_retirement_facts(self):
        launcher.verify_openssh_join(joined(),'a'*64)
        mutations=[('active',1),('active',False),('binary_sha256','b'*64),
                   ('listener_joined',False),('service_account_removed',False),
                   ('sudoers_removed',False),('created_worker_config_removed',False),
                   ('unknown_or_adopted_children',True),
                   ('fixture_modified_global_sshd_or_default_keys',True),
                   ('full_product_completion',True),('vm_or_no_share_qualification',True)]
        for name,value in mutations:
            with self.subTest(name=name,value=value):
                candidate=joined();candidate[name]=value
                with self.assertRaises(AssertionError):launcher.verify_openssh_join(candidate,'a'*64)
        candidate=joined();candidate['unreviewed_grant']=True
        with self.assertRaises(AssertionError):launcher.verify_openssh_join(candidate,'a'*64)

    def test_capability_only_never_opens_provider_metadata_or_uses_auth_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)/'build';base.mkdir()
            public=Path(temp)/'public'
            (base/'image.id').write_text('sha256:'+'b'*64+'\n')
            (base/'preflight-policy.json').write_bytes(b'fixed-public-policy')
            actual_read=launcher.bounded_file
            def read(path,limit=65536):
                self.assertNotIn(Path(path).name,['private-inputs.json','limited-provider.key'])
                return actual_read(path,limit)
            seen=[]
            def run(argv,**kwargs):
                seen.append(argv)
                self.assertIn('--openssh',argv);self.assertIn('--capability-only',argv)
                self.assertNotIn('--auth-file',argv);self.assertNotIn('--auth-sha',argv)
                self.assertNotIn('--limited-account-attested',argv);self.assertNotIn('--peer',argv)
                kwargs['stderr'].write(b'ANV_OWNER_FIXTURE_STAGE=owner-capability-probe\n')
                return subprocess.CompletedProcess(argv,1)
            with mock.patch.object(sys,'argv',['launcher',str(base),str(public),'--capability-only']), \
                 mock.patch.object(sys,'platform','linux'), \
                 mock.patch.object(launcher.os,'getuid',return_value=1000), \
                 mock.patch.object(launcher.os,'getgid',return_value=1000), \
                 mock.patch.object(launcher,'bounded_file',side_effect=read), \
                 mock.patch.object(launcher.subprocess,'run',side_effect=run), \
                 self.assertRaises(SystemExit):
                launcher.main()
            self.assertEqual(len(seen),1)
            report=json.loads((public/'owner-producer.json').read_bytes())
            self.assertEqual(report['mode'],'source-free-openssh-capability')
            self.assertEqual(report['exit_code'],1)
            self.assertFalse((public/'openssh-capability-outcomes.json').exists())
            self.assertFalse((public/'developer-outcomes.json').exists())

    def test_zero_subordinate_exit_without_join_cannot_qualify(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)/'build';base.mkdir()
            public=Path(temp)/'public';public.mkdir()
            (base/'private-inputs.json').write_text(json.dumps({
                'image':'sha256:'+'a'*64,'policy_sha256':'b'*64,'auth_sha256':'c'*64}))
            with mock.patch.object(sys,'argv',['launcher',str(base),str(public)]), \
                 mock.patch.object(sys,'platform','linux'), \
                 mock.patch.object(launcher.os,'getuid',return_value=1000), \
                 mock.patch.object(launcher.os,'getgid',return_value=1000), \
                 mock.patch.object(launcher.subprocess,'run',return_value=subprocess.CompletedProcess([],0)), \
                 self.assertRaises(FileNotFoundError):
                launcher.main()
            self.assertFalse((public/'developer-outcomes.json').exists())

    def test_unavailable_bounded_log_still_publishes_failure_receipt(self):
        for timeout in [False,True]:
            with self.subTest(timeout=timeout),tempfile.TemporaryDirectory() as temp:
                base=Path(temp)/'build';base.mkdir()
                public=Path(temp)/'public'
                (base/'image.id').write_text('sha256:'+'b'*64+'\n')
                (base/'preflight-policy.json').write_bytes(b'fixed-public-policy')
                def run(argv,**kwargs):
                    kwargs['stderr'].write(b'x'*((1<<20)+1))
                    if timeout:raise subprocess.TimeoutExpired(argv,1)
                    return subprocess.CompletedProcess(argv,1)
                with mock.patch.object(sys,'argv',['launcher',str(base),str(public),'--capability-only']), \
                     mock.patch.object(sys,'platform','linux'), \
                     mock.patch.object(launcher.os,'getuid',return_value=1000), \
                     mock.patch.object(launcher.os,'getgid',return_value=1000), \
                     mock.patch.object(launcher.subprocess,'run',side_effect=run), \
                     self.assertRaises(SystemExit):
                    launcher.main()
                report=json.loads((public/'owner-producer.json').read_bytes())
                self.assertFalse(report['diagnostic_available'])
                self.assertEqual(report['stages'],[])
                self.assertEqual(report['exit_code'],None if timeout else 1)
                self.assertFalse(report['full_product_completion'])
                self.assertFalse((public/'openssh-capability-outcomes.json').exists())


if __name__=='__main__':
    unittest.main()
