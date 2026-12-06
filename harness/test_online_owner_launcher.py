import json
import io
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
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

    def test_probe_failure_observation_is_closed_and_preserves_original_failure(self):
        facts={'kind':'anv-agent-ready-probe-failure-1','stage':'callback-count','client_stage':'ready-frame',
               'callback_count':0,'callback_admitted':False,'caller_context':'active',
               'result_fields_present':False,'observation_only':True,'result_authority':False,
               'cleanup_authority':False,'full_product_completion':False}
        raw=json.dumps(facts,separators=(',',':')).encode()
        stderr=worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+raw+b'\n'
        self.assertEqual(worker.parse_ready_probe_failure(stderr),facts)
        variants=[stderr+b'private extra line\n',stderr.replace(b'ready-frame',b'private raw cause'),
                  stderr.replace(b'"callback_count":0',b'"callback_count":false'),
                  stderr.replace(b'"observation_only":true',b'"observation_only":1'),
                  stderr.replace(b'"cleanup_authority":false',b'"cleanup_authority":true'),
                  stderr.replace(b'"callback_admitted":false',b'"callback_admitted":true'),
                  stderr.replace(b'"caller_context":"active"',b'"caller_context":"private context"'),
                  stderr.replace(b'"stage":',b'"stage":"private raw value","stage":',1),
                  stderr.replace(b'"kind":',b'"private":"sk-synthetic-hidden-value","kind":',1),
                  stderr.replace(b'{',b'{ ',1),b'private raw stderr',stderr+b'x'*4096]
        for number,captured in enumerate([stderr]+variants):
            with self.subTest(number=number),tempfile.TemporaryDirectory() as temp:
                output=Path(temp)
                with mock.patch.object(worker.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',captured)),self.assertRaises(AssertionError):
                    worker.run_owner_command(['/fixed/probe'],stage='owner-capability-probe',output=output,
                        uid=os.getuid(),gid=os.getgid(),environment={})
                saved=(output/'public-owner-command-failure.json').read_bytes();value=json.loads(saved)
                launcher.verify_owner_command_failure(value)
                self.assertEqual(value['stderr_sha256'],hashlib.sha256(captured).hexdigest())
                self.assertEqual(value['stderr_bytes'],len(captured))
                self.assertEqual('probe_failure' in value,number==0)
                self.assertNotIn(b'private raw',saved);self.assertNotIn(b'sk-synthetic',saved)
                self.assertFalse(value['result_authority']);self.assertFalse(value['cleanup_authority'])
        with tempfile.TemporaryDirectory() as temp:
            worker.owner_command_failure(Path(temp),os.getuid(),os.getgid(),'owner-pinned-profile','exit-refused',1,b'',stderr)
            self.assertNotIn('probe_failure',json.loads((Path(temp)/'public-owner-command-failure.json').read_bytes()))

    def test_parent_rejects_invented_probe_authority_and_wrong_channel(self):
        facts={'kind':'anv-agent-ready-probe-failure-1','stage':'callback-count','client_stage':'ready-frame',
               'callback_count':0,'callback_admitted':False,'caller_context':'active',
               'result_fields_present':False,'observation_only':True,'result_authority':False,
               'cleanup_authority':False,'full_product_completion':False}
        with tempfile.TemporaryDirectory() as temp:
            worker.owner_command_failure(Path(temp),os.getuid(),os.getgid(),'owner-capability-probe','exit-refused',1,b'',
                worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+json.dumps(facts,separators=(',',':')).encode()+b'\n')
            value=json.loads((Path(temp)/'public-owner-command-failure.json').read_bytes())
        launcher.verify_owner_command_failure(value)
        for name,changed in [('stage','owner-transport-key'),('exit_code',7),('stdout_bytes',1),('stderr_bytes',4097),('stderr_sha256','a'*64)]:
            with self.subTest(name=name):
                mutant=dict(value);mutant[name]=changed
                with self.assertRaises((AssertionError,ValueError)):launcher.verify_owner_command_failure(mutant)
        for name,changed in [('result_authority',True),('callback_count',False),('client_stage','private cause')]:
            with self.subTest(name=name):
                mutant=dict(value);mutant['probe_failure']=dict(facts);mutant['probe_failure'][name]=changed
                with self.assertRaises((AssertionError,ValueError)):launcher.verify_owner_command_failure(mutant)

    def test_worker_failure_is_separate_closed_observation_never_authority(self):
        facts={'kind':'anv-agent-ready-probe-failure-1','stage':'callback-count',
               'client_stage':'ssh-extended-stderr','original_client_stage':'ready-frame',
               'ssh_stderr_observed':True,
               'worker_failure':{'kind':'anv-remote-worker-failure-1','stage':'source-free-capability',
                                 'guard_phase':'agent-exec','guard_detail':'capability-exit'},
               'callback_count':0,'callback_admitted':False,'caller_context':'active',
               'result_fields_present':False,'observation_only':True,'result_authority':False,
               'cleanup_authority':False,'full_product_completion':False}
        stderr=worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+json.dumps(facts,separators=(',',':')).encode()+b'\n'
        self.assertEqual(worker.parse_ready_probe_failure(stderr),facts)
        with tempfile.TemporaryDirectory() as temp:
            worker.owner_command_failure(Path(temp),os.getuid(),os.getgid(),'owner-capability-probe','exit-refused',1,b'',stderr)
            value=json.loads((Path(temp)/'public-owner-command-failure.json').read_bytes())
        launcher.verify_owner_command_failure(value)
        self.assertEqual(value['probe_failure']['original_client_stage'],'ready-frame')
        self.assertFalse(value['result_authority']);self.assertFalse(value['cleanup_authority'])
        changes=[('ssh_stderr_observed',False),('original_client_stage','ssh-extended-stderr'),
                 ('original_client_stage','private predicate'),('client_stage','ready-frame')]
        for name,changed in changes:
            mutant=dict(facts);mutant[name]=changed
            with self.subTest(name=name),self.assertRaises(ValueError):worker.validate_ready_probe_failure(mutant)
        for name,changed in [('raw','sk-synthetic-private'),('stage','private-stage'),
                             ('guard_phase','private-phase'),('guard_detail','private-detail'),('result_authority',True)]:
            mutant=dict(facts);mutant['worker_failure']=dict(facts['worker_failure']);mutant['worker_failure'][name]=changed
            raw=worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+json.dumps(mutant,separators=(',',':')).encode()+b'\n'
            with self.subTest(name=name):self.assertIsNone(worker.parse_ready_probe_failure(raw))
        no_record=dict(facts);del no_record['worker_failure']
        worker.validate_ready_probe_failure(no_record)  # Partial/unknown SSH record stays unavailable.

    def test_successful_owner_command_has_no_failure_or_authority_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)
            with mock.patch.object(worker.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'public-only',b'')):
                self.assertEqual(worker.run_owner_command(['/fixed/program'],stage='owner-pinned-profile',output=output,
                    uid=os.getuid(),gid=os.getgid(),environment={}),b'public-only')
            self.assertEqual(list(output.iterdir()),[])

    def test_rejected_ssh_prefix_is_bounded_private_and_hash_bound(self):
        first_write=b'2026/12/04 17:22:34 http: private-host /private/path sk-synthetic-private\n'
        prefix={'kind':'anv-ssh-rejected-prefix-1','class':'go-http-log-prefix',
                'prefix_bytes':len(first_write),'prefix_sha256':hashlib.sha256(first_write).hexdigest(),
                'covered_first_write':True}
        facts={'kind':'anv-agent-ready-probe-failure-1','stage':'callback-count',
               'client_stage':'ssh-extended-stderr','original_client_stage':'ready-frame',
               'ssh_stderr_observed':True,'ssh_stderr_prefix':prefix,'callback_count':0,
               'callback_admitted':False,'caller_context':'active','result_fields_present':False,
               'observation_only':True,'result_authority':False,'cleanup_authority':False,'full_product_completion':False}
        stderr=worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+json.dumps(facts,separators=(',',':')).encode()+b'\n'
        self.assertEqual(worker.parse_ready_probe_failure(stderr),facts)
        with tempfile.TemporaryDirectory() as temp:
            worker.owner_command_failure(Path(temp),os.getuid(),os.getgid(),'owner-capability-probe','exit-refused',1,b'',stderr)
            raw=(Path(temp)/'public-owner-command-failure.json').read_bytes();value=json.loads(raw)
        launcher.verify_owner_command_failure(value)
        self.assertNotEqual(prefix['prefix_bytes'],value['stderr_bytes'])
        for body in [b'private-host',b'/private/path',b'sk-synthetic-private']:
            self.assertNotIn(body,raw)
        changed=json.loads(json.dumps(value));changed['probe_failure']['ssh_stderr_prefix']['prefix_sha256']='a'*64
        with self.assertRaises(AssertionError):launcher.verify_owner_command_failure(changed)
        for name,changed in [('class','private class'),('class','worker-record-complete'),('prefix_bytes',False),
                             ('prefix_bytes',0),('prefix_bytes',513),('prefix_sha256','A'*64),
                             ('prefix_sha256','a'*63),('covered_first_write',1),('covered_first_write',False),
                             ('raw','sk-synthetic-private'),('result_authority',True)]:
            mutant=dict(facts);mutant['ssh_stderr_prefix']=dict(prefix);mutant['ssh_stderr_prefix'][name]=changed
            captured=worker.READY_PROBE_REFUSAL+worker.READY_PROBE_PREFIX+json.dumps(mutant,separators=(',',':')).encode()+b'\n'
            with self.subTest(name=name,changed=type(changed).__name__):self.assertIsNone(worker.parse_ready_probe_failure(captured))
        duplicate=stderr.replace(b'"prefix_sha256":',b'"prefix_sha256":"sk-synthetic-private","prefix_sha256":',1)
        self.assertIsNone(worker.parse_ready_probe_failure(duplicate))
        for marker in worker.READY_SSH_PREFIX_CLASSES-{'worker-record-complete'}:
            mutant=dict(facts);mutant['ssh_stderr_prefix']=dict(prefix,**{'class':marker})
            worker.validate_ready_probe_failure(mutant)
        bounded=dict(facts);bounded['ssh_stderr_prefix']=dict(prefix,prefix_bytes=512,covered_first_write=False)
        worker.validate_ready_probe_failure(bounded)
        complete=dict(facts);complete['ssh_stderr_prefix']=dict(prefix,**{'class':'worker-record-complete'})
        complete['worker_failure']={'kind':'anv-remote-worker-failure-1','stage':'source-free-capability','guard_phase':'agent-exec','guard_detail':'capability-exit'}
        worker.validate_ready_probe_failure(complete)
        complete['ssh_stderr_prefix']=dict(prefix)
        with self.assertRaises(ValueError):worker.validate_ready_probe_failure(complete)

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

    def test_interactive_modes_reject_capability_mix_before_any_input_or_launch(self):
        self.assertEqual(launcher.launch_modes([]),(False,False))
        self.assertEqual(launcher.launch_modes(['--capability-only']),(True,False))
        self.assertEqual(launcher.launch_modes(['--interactive']),(False,True))
        for flags in [['--capability-only','--interactive'],['--interactive','--capability-only'],
                      ['--interactive','--interactive'],['--unknown']]:
            with self.subTest(flags=flags),mock.patch.object(sys,'argv',['launcher','not-opened-base','not-created-public',*flags]), \
                 mock.patch.object(launcher,'bounded_file',side_effect=AssertionError('input read')), \
                 mock.patch.object(launcher.Path,'resolve',side_effect=AssertionError('path accessed')), \
                 mock.patch.object(launcher.subprocess,'run',side_effect=AssertionError('child launched')),self.assertRaises(ValueError):
                launcher.main()
        args=['worker','--binary','not-opened','--image','sha256:'+'a'*64,'--policy','not-opened',
              '--policy-sha','b'*64,'--owner-uid','1001','--owner-gid','1001','--output','not-created',
              '--capability-only','--interactive','--auth-file','sk-synthetic-private-must-not-echo']
        errors=io.StringIO()
        with mock.patch.object(sys,'argv',args),mock.patch.object(sys,'stderr',errors), \
             mock.patch.object(worker,'phase',side_effect=AssertionError('entered fixture')), \
             mock.patch.object(worker,'read',side_effect=AssertionError('input read')), \
             mock.patch.object(worker.pwd,'getpwuid',side_effect=AssertionError('identity lookup')),self.assertRaises(SystemExit) as caught:
            worker.main()
        self.assertEqual(caught.exception.code,2)
        self.assertNotIn('sk-synthetic-private',errors.getvalue())

    def test_owner_driver_argv_preserves_finite_exactly_and_changes_only_explicit_mode(self):
        args=SimpleNamespace(binary='/fixed/anv',image='sha256:'+'a'*64,policy_sha='b'*64,auth_sha='c'*64,
                             capability_only=False,interactive=False)
        with mock.patch.object(worker.Path,'resolve',return_value=Path('/fixed/anv')):
            finite=worker.owner_driver_argv(args,'/owner/policy','/owner/auth','/owner/output','/owner/remote','d'*64)
            expected=[sys.executable,str(worker.ROOT/'harness/online_agent_acceptance.py'),'--binary','/fixed/anv',
                '--image',args.image,'--policy','/owner/policy','--policy-sha',args.policy_sha,
                '--auth-file','/owner/auth','--auth-sha',args.auth_sha,'--output','/owner/output',
                '--remote-worker','/owner/remote','--remote-sha','d'*64,'--real-codex','--limited-account-attested']
            self.assertEqual(finite,expected)
            args.interactive=True
            interactive=worker.owner_driver_argv(args,'/owner/policy','/owner/auth','/owner/output','/owner/remote','d'*64)
            self.assertEqual(interactive,[value if value!='--real-codex' else '--real-codex-pty' for value in finite])
        args.capability_only=True
        with mock.patch.object(worker.Path,'resolve',side_effect=AssertionError('path accessed')),self.assertRaises(AssertionError):
            worker.owner_driver_argv(args,'unused','unused','unused','unused','d'*64)

    def test_interactive_parent_propagates_flag_and_zero_is_not_application_proof(self):
        for variant in ['exit-refused','producer-only','finite-report','invented-status','interactive-report']:
            with self.subTest(variant=variant),tempfile.TemporaryDirectory() as temporary:
                base=Path(temporary)/'base';base.mkdir();public=Path(temporary)/'public';public.mkdir()
                (base/'anv').write_bytes(b'inert-public-binary-not-executed')
                (base/'private-inputs.json').write_text(json.dumps({'image':'sha256:'+'a'*64,'policy_sha256':'b'*64,'auth_sha256':'c'*64}))
                seen=[]
                def run(argv,**kwargs):
                    seen.append(list(map(str,argv)))
                    self.assertEqual(argv.count('--interactive'),1);self.assertNotIn('--capability-only',argv)
                    self.assertIn('--auth-file',argv);self.assertIn('--limited-account-attested',argv)
                    kwargs['stderr'].write(b'ANV_OWNER_FIXTURE_STAGE=owner-real-agent-workflow\n')
                    output=base/'worker-acceptance';output.mkdir()
                    value=joined();value['binary_sha256']=hashlib.sha256((base/'anv').read_bytes()).hexdigest()
                    (output/'public-peer-stats.json').write_text(json.dumps(value))
                    if variant not in ['exit-refused','producer-only']:
                        dest=output/'owner/acceptance';dest.mkdir(parents=True)
                        facts=dict.fromkeys(['installed_binary_verified','environment_imported_and_original_retained',
                            'signed_public_projection_prepared','real_codex_executed','developer_workflow_pass',
                            'original_host_credentials_retained_and_unavailable','original_signed_tests_restored_for_fresh_offline_retest',
                            'no_model_code_executed_on_host'],True)
                        facts.update(interactive_codex_requested=variant!='finite-report',interactive_agent_qualified=variant!='finite-report',
                                     interactive_guest_exit_status_verified=variant=='invented-status')
                        (dest/'online-agent.json').write_text(json.dumps(facts))
                    return subprocess.CompletedProcess(argv,1 if variant=='exit-refused' else 0)
                with mock.patch.object(sys,'argv',['launcher',str(base),str(public),'--interactive']), \
                     mock.patch.object(sys,'platform','linux'),mock.patch.object(launcher.os,'getuid',return_value=1000), \
                     mock.patch.object(launcher.os,'getgid',return_value=1000),mock.patch.object(launcher.subprocess,'run',side_effect=run):
                    if variant=='interactive-report':launcher.main()
                    else:
                        with self.assertRaises(SystemExit if variant=='exit-refused' else AssertionError):launcher.main()
                self.assertEqual(len(seen),1)
                producer=json.loads((public/'owner-producer.json').read_bytes())
                self.assertEqual(producer['mode'],'real-interactive-agent-workflow');self.assertFalse(producer['full_product_completion'])
                outcomes=public/'developer-outcomes.json'
                if variant in ['exit-refused','producer-only','invented-status']:self.assertFalse(outcomes.exists())
                else:
                    value=json.loads(outcomes.read_bytes())
                    self.assertIs(value['interactive_agent_qualified'],variant=='interactive-report')
                    self.assertFalse(value['interactive_guest_exit_status_verified']);self.assertFalse(value['full_product_completion'])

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
