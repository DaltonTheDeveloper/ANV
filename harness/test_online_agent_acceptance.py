"""Public archive and file-only replay controls; never a real-agent positive."""
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import online_agent_acceptance as acceptance
import online_acceptance_platform as native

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
        for name in ['anv-codex-agent','anv-codex-agent-pty','anv-codex-tui-bootstrap','anv-online-verify','anv_codex_terminal.py']:
            (inputs/name).write_bytes(b'inert test source\n')
        return archive,inputs

    def test_online_work_plan_saves_only_public_intent_and_refuses_changed_kind_or_digest(self):
        # All referenced files are deliberately absent: saving must not inspect
        # provider/profile/project bytes or launch any work/model transaction.
        binary=self.root/'not-executed-anv'
        arguments=['--remote-worker',str(self.root/'absent-remote.json'),'a'*64,'agent-work',
                   str(self.root/'absent-agent-profile.json'),'b'*64,'project-work-changes',
                   str(self.root/'absent-owner.pub'),str(self.root/'absent-snapshot'),'c'*64,
                   'sha256:'+'d'*64,str(self.root/'absent-changes.json'),'e'*64,str(self.root/'new.patch')]
        expected={'version':1,'kind':'anv-online-reviewed-work-1','args':arguments}
        calls=[]
        def saving(argv):
            calls.append(list(map(str,argv)))
            self.assertEqual(argv[1],'work-plan')
            acceptance.write_new(Path(argv[2]),json.dumps(expected,separators=(',',':')).encode())
            return {'stdout':hashlib.sha256(Path(argv[2]).read_bytes()).hexdigest().encode()+b'\n'}
        path=self.root/'public-online-plan.json'
        digest,saved=acceptance.save_remote_online_work_plan(binary,arguments,path,saving)
        self.assertEqual(digest,hashlib.sha256(saved[0]).hexdigest())
        self.assertEqual(json.loads(saved[0]),expected)
        self.assertEqual(calls,[[str(binary),'work-plan',str(path),*arguments]])
        self.assertEqual(set(p.name for p in self.root.iterdir()),{'public-online-plan.json'})
        expected['kind']='anv-offline-reviewed-work-1'
        with self.assertRaises(ValueError):
            acceptance.save_remote_online_work_plan(binary,arguments,self.root/'wrong-kind.json',saving)
        expected['kind']='anv-online-reviewed-work-1'
        def wrong_digest(argv):
            saving(argv)
            return {'stdout':b'0'*64+b'\n'}
        with self.assertRaises(ValueError):
            acceptance.save_remote_online_work_plan(binary,arguments,self.root/'wrong-digest.json',wrong_digest)

    def worker_setup_args(self):
        return SimpleNamespace(remote_worker=None,remote_sha=None,runtime_state=None,
            worker_transport_key=str(self.root/'existing-private-transport.key'),
            worker_description=str(self.root/'administrator-description.json'),worker_description_sha='a'*64,
            worker_address='127.0.0.1:2222',worker_user='anvworker',worker_host_key='trusted-public-wire',
            image='sha256:'+'b'*64,policy='not-opened-policy',policy_sha='c'*64,
            auth_file='provider-input-must-not-be-read',auth_sha='d'*64,limited_account_attested=True)

    def test_trusted_worker_setup_rejects_partial_mixed_routes_before_any_io(self):
        args=self.worker_setup_args()
        with mock.patch.object(acceptance,'regular',side_effect=AssertionError('input read')), \
             mock.patch.object(acceptance,'native_tools',side_effect=AssertionError('tool access')):
            self.assertTrue(acceptance.remote_setup_selected(args))
            for name in acceptance.REMOTE_SETUP_FIELDS:
                bad=SimpleNamespace(**vars(args));setattr(bad,name,None)
                with self.subTest(field=name),self.assertRaises(ValueError):acceptance.remote_setup_selected(bad)
            for name,value in [('remote_worker','existing-profile'),('remote_sha','e'*64),('runtime_state','local-state'),
                               ('worker_transport_key','relative.key'),('worker_description','relative.json'),
                               ('worker_description',str(self.root/'unused'/'..'/'description.json')),
                               ('worker_description_sha','A'*64),('worker_address','host\nextra'),('worker_user','')]:
                bad=SimpleNamespace(**vars(args));setattr(bad,name,value)
                with self.subTest(field=name),self.assertRaises(ValueError):acceptance.remote_setup_selected(bad)
            with mock.patch.object(sys,'argv',['driver','--binary','not-opened','--output',str(self.root/'fresh'),
                                               '--real-codex','--worker-address','127.0.0.1:2222']),self.assertRaises(ValueError):
                acceptance.main()
        self.assertFalse((self.root/'fresh').exists())
        remote,needed,missing,_=acceptance.execution_requirements(args,{'system':'windows','elevated':False})
        self.assertTrue(remote);self.assertFalse(needed);self.assertEqual(missing,[])

    def test_created_profile_requires_check_before_any_provider_inputs(self):
        args=self.worker_setup_args();calls=[]
        profile=self.root/'worker-profile.json'
        profile_raw=b'{"public-test-profile":"canonical-inert-fixture"}'
        digest=acceptance.sha(profile_raw)
        def run(argv):
            argv=list(map(str,argv));calls.append(argv)
            self.assertNotIn(args.auth_file,argv);self.assertNotIn(args.policy,argv)
            if argv[1]=='remote-profile':
                self.assertEqual(argv,['/native/anv','remote-profile',str(profile),args.worker_transport_key,
                    args.worker_address,args.worker_user,args.worker_host_key,args.worker_description,args.worker_description_sha])
                acceptance.write_new(profile,profile_raw)
                return {'stdout':('remote profile digest: '+digest+'\n').encode(),'stderr':b''}
            self.assertEqual(argv,['/native/anv','remote-check',str(profile),digest,args.image])
            return {'stdout':acceptance.REMOTE_CHECK_MESSAGE,'stderr':b''}
        native_read=acceptance.regular
        def read(path,*limits):
            self.assertEqual(Path(path),profile)
            return native_read(path,*limits)
        with mock.patch.object(acceptance,'regular',side_effect=read):
            selected,expected,before=acceptance.prepare_remote_worker_profile('/native/anv',args,self.root,run)
        self.assertEqual((selected,expected),(profile,digest))
        self.assertEqual(before,native_read(profile,65536));self.assertEqual(len(calls),2)
        self.assertEqual(set(p.name for p in self.root.iterdir()),{'worker-profile.json'})
        with self.assertRaises(FileExistsError):acceptance.prepare_remote_worker_profile('/native/anv',args,self.root,run)

    def test_worker_setup_wrong_digest_check_result_or_profile_change_withholds_completion(self):
        args=self.worker_setup_args()
        for variant in ['digest','check','stderr','changed','duplicate-footer']:
            base=self.root/variant;base.mkdir()
            profile=base/'worker-profile.json';raw=b'public inert profile'
            calls=[]
            def run(argv):
                calls.append(list(map(str,argv)))
                if argv[1]=='remote-profile':
                    acceptance.write_new(profile,raw)
                    digest='0'*64 if variant=='digest' else acceptance.sha(raw)
                    return {'stdout':('remote profile digest: '+digest+'\n').encode(),'stderr':b''}
                if variant=='changed':profile.write_bytes(b'changed private profile')
                return {'stdout':acceptance.REMOTE_CHECK_MESSAGE*(2 if variant=='duplicate-footer' else 1) if variant!='check' else b'',
                        'stderr':b'error' if variant=='stderr' else b''}
            with self.subTest(variant=variant),self.assertRaises(ValueError):
                acceptance.prepare_remote_worker_profile('/native/anv',args,base,run)
            self.assertEqual(len(calls),1 if variant=='digest' else 2)
            self.assertTrue(profile.exists())  # Failure never removes/adopts created setup.

    def test_interactive_mode_requires_ordinary_linux_and_complete_remote_route_before_io(self):
        args=self.worker_setup_args();args.real_codex_pty=True
        with mock.patch.object(acceptance.sys,'platform','linux'),mock.patch.object(acceptance.os,'getuid',return_value=1000,create=True), \
             mock.patch.object(acceptance.os,'geteuid',return_value=1000,create=True),mock.patch.object(acceptance.os,'getgid',return_value=1000,create=True), \
             mock.patch.object(acceptance.os,'getegid',return_value=1000,create=True):
            self.assertTrue(acceptance.interactive_route_selected(args))
        for system,uid,euid,gid,egid,state in [('darwin',501,501,20,20,None),('win32',1000,1000,1000,1000,None),
                ('linux',0,0,0,0,None),('linux',1000,0,1000,1000,None),('linux',1000,1000,1000,0,None),
                ('linux',1000,1000,1000,1000,'local')]:
            bad=SimpleNamespace(**vars(args));bad.runtime_state=state
            with self.subTest(system=system,uid=uid,euid=euid),mock.patch.object(acceptance.sys,'platform',system), \
                 mock.patch.object(acceptance.os,'getuid',return_value=uid,create=True),mock.patch.object(acceptance.os,'geteuid',return_value=euid,create=True), \
                 mock.patch.object(acceptance.os,'getgid',return_value=gid,create=True),mock.patch.object(acceptance.os,'getegid',return_value=egid,create=True),self.assertRaises(ValueError):
                acceptance.interactive_route_selected(bad)
        bad=SimpleNamespace(remote_worker=None,remote_sha=None,runtime_state=None,real_codex_pty=True)
        with mock.patch.object(acceptance.sys,'platform','linux'),mock.patch.object(acceptance.os,'getuid',return_value=1000,create=True), \
             mock.patch.object(acceptance.os,'geteuid',return_value=1000,create=True),mock.patch.object(acceptance.os,'getgid',return_value=1000,create=True), \
             mock.patch.object(acceptance.os,'getegid',return_value=1000,create=True),self.assertRaises(ValueError):
            acceptance.interactive_route_selected(bad)
        with mock.patch.object(sys,'argv',['driver','--binary','not-opened','--output',str(self.root/'fresh-pty'),
                                           '--real-codex-pty','--runtime-state','local']), \
             mock.patch.object(acceptance,'native_tools',side_effect=AssertionError('tool accessed')),self.assertRaises(ValueError):
            acceptance.main()
        self.assertFalse((self.root/'fresh-pty').exists())

    def test_interactive_completion_requires_all_joins_and_capture_binding_never_marker_alone(self):
        streams={'stdout':b'public terminal bytes\r\n','stderr':b'protected owner status'}
        facts={'kind':'anv-owner-interactive-session-1','outcome':'joined-restored','failure_stage':'none',
               'exit_controls_sent':1,'terminal_bytes':len(streams['stdout']),'stderr_bytes':len(streams['stderr']),
               'command_exit_code':0}
        flags=['controlling_tty_created','raw_mode_observed','child_waited','terminal_eof','stderr_eof',
               'termios_restored','stdio_flags_restored','owned_handles_closed','completion_marker_observed','original_intent_current']
        never=['guest_exit_status_verified','result_authority','cleanup_authority','real_model_qualified','full_product_completion']
        facts.update({n:True for n in flags});facts.update({n:False for n in never})
        acceptance.require_interactive_completion(facts,streams)
        mutants=[dict(facts,**{n:False}) for n in flags]+[dict(facts,**{n:True}) for n in never]
        mutants += [dict(facts,command_exit_code=True),dict(facts,exit_controls_sent=True),dict(facts,exit_controls_sent=0),
                    dict(facts,terminal_bytes=facts['terminal_bytes']+1),dict(facts,stderr_bytes=False),
                    dict(facts,outcome='refused'),dict(facts,failure_stage='owned-close'),dict(facts,extra='unknown')]
        for value in mutants:
            with self.subTest(field=[k for k in value if value.get(k)!=facts.get(k)]),self.assertRaises(ValueError):
                acceptance.require_interactive_completion(value,streams)
        with self.assertRaises(ValueError):acceptance.require_interactive_completion({'completion_marker_observed':True},streams)
        with self.assertRaises(ValueError):acceptance.require_interactive_completion(facts,{'stdout':b''})

    def test_interactive_boundary_receipts_require_framed_typed_facts_preserving_finite_legacy(self):
        paths=['/owner/config.env','/owner/vault.bin','/owner/key']
        facts={'kind':'anv-boundary-path-facts-1','posix_direct_open_denials':3,'windows_paths_as_data':0,
               'win32_open_performed':False,'common_share_anchors_checked':0}
        line=b'ANV_BOUNDARY_PATH_FACTS '+json.dumps(facts,separators=(',',':')).encode()+b'\n'
        for data in [line,b'\x1b%G\n'+line,line.replace(b'\n',b'\r\n')]:
            self.assertEqual(acceptance.boundary_path_facts(data,paths,'linux',required=True),facts)
        for data in [b'ANV_ONLINE_PROJECT_BOUNDARY_PROBE_PASSED\n',b'',b'\x1b%G'+line]:
            with self.subTest(data=type(data).__name__),self.assertRaises(ValueError):
                acceptance.boundary_path_facts(data,paths,'linux',required=True)
        self.assertIsNone(acceptance.boundary_path_facts(b'legacy Linux output\n',paths,'linux'))
        for name,value in [('posix_direct_open_denials',True),('posix_direct_open_denials',2),
                           ('windows_paths_as_data',1),('win32_open_performed',True)]:
            changed=dict(facts);changed[name]=value
            with self.subTest(field=name),self.assertRaises(ValueError):
                acceptance.boundary_path_facts(b'ANV_BOUNDARY_PATH_FACTS '+json.dumps(changed,separators=(',',':')).encode()+b'\n',paths,'linux',required=True)

    def test_interactive_plan_has_distinct_kind_and_cannot_cross_finite_mode(self):
        arguments=['--remote-worker',str(self.root/'absent-remote.json'),'a'*64,'agent-work-pty',
                   str(self.root/'absent-agent-profile.json'),'b'*64,'project-work-changes-pty',
                   str(self.root/'absent-owner.pub'),str(self.root/'absent-snapshot'),'c'*64,
                   'sha256:'+'d'*64,str(self.root/'absent-changes.json'),'e'*64,str(self.root/'new.patch')]
        expected={'version':1,'kind':'anv-online-interactive-reviewed-work-1','args':arguments}
        calls=[]
        def save(argv):
            calls.append(list(map(str,argv)))
            acceptance.write_new(Path(argv[2]),json.dumps(expected,separators=(',',':')).encode())
            return {'stdout':acceptance.sha(Path(argv[2]).read_bytes()).encode()+b'\n'}
        digest,saved=acceptance.save_remote_online_work_plan('/not-executed',arguments,self.root/'interactive.json',save,interactive=True)
        self.assertEqual(acceptance.sha(saved[0]),digest);self.assertEqual(len(calls),1)
        with self.assertRaises(ValueError):acceptance.save_remote_online_work_plan('/not-executed',arguments,self.root/'finite.json',save)
        expected['kind']='anv-online-reviewed-work-1'
        with self.assertRaises(ValueError):acceptance.save_remote_online_work_plan('/not-executed',arguments,self.root/'wrong-kind.json',save,interactive=True)
        with self.assertRaises(ValueError):acceptance.save_remote_online_work_plan('/not-executed',arguments,self.root/'bool.json',save,interactive=1)

    def test_verified_archive_context_no_execution_and_fresh_output(self):
        archive,inputs = self.archive()
        with mock.patch.object(context,'HERE',inputs):
            report = context.prepare('amd64',self.root/'context',archive)
            self.assertFalse(report['native_execution_verified'])
            self.assertFalse(report['contains_auth_or_project_source'])
            self.assertIn('anv-codex-agent-pty',report['files'])
            self.assertIn('anv-codex-tui-bootstrap',report['files'])
            self.assertIn('anv_codex_terminal.py',report['files'])
            self.assertIn('COPY anv-codex-agent-pty /usr/local/libexec/anv-codex-agent-pty',
                          (self.root/'context/Dockerfile').read_text())
            self.assertIn('COPY anv-codex-tui-bootstrap /usr/local/libexec/anv-codex-tui-bootstrap',
                          (self.root/'context/Dockerfile').read_text())
            self.assertIn('COPY anv_codex_terminal.py /usr/local/libexec/anv_codex_terminal.py',
                          (self.root/'context/Dockerfile').read_text())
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

    def test_fresh_offline_retest_preserves_replay_and_uses_only_trusted_test_bytes(self):
        candidate=self.root/'candidate';candidate.mkdir()
        retained={'.anv':b'prior public projection reference\n',
                  'calculator.py':b'def add(left, right):\n    return left + right\n',
                  'test_calculator.py':b'raise RuntimeError("candidate test must not execute or be selected")\n',
                  'anv-boundaries.json':b'prior boundary bytes\n'}
        for name,raw in retained.items():acceptance.write_new(candidate/name,raw)
        before={name:acceptance.regular(candidate/name) for name in retained}
        original_test=b'original trusted test bytes\n'
        boundary={'kind':'anv-synthetic-online-boundaries-1','host_paths':['/owner/original/config.env'],
                  'project_env_names':['ANV_PROJECT_TOKEN','ANV_HOST_CANARY']}
        calls=[]
        def run(argv):
            argv=list(map(str,argv));calls.append(argv)
            source=self.root/'retest-source';owner=self.root/'retest-owner'
            if 'migrate' in argv:
                self.assertEqual(argv,['/fixed/anv','--key-file','/owner/key','migrate',str(source),'config.env',str(owner),str(source/'.anv')])
                self.assertFalse((source/'.anv').exists())
                self.assertEqual(acceptance.regular(source/'test_calculator.py')[0],original_test)
                self.assertEqual(acceptance.regular(source/'calculator.py')[0],retained['calculator.py'])
                acceptance.write_new(source/'.anv',b'new reference from owned migration\n')
                return {'stdout':b''}
            if 'project-stage' in argv:
                self.assertEqual(argv[5:8],[str(source),str(self.root/'retest-snapshot'),'.anv'])
                return {'stdout':b'a'*64+b'\n'}
            self.assertEqual(argv[1],'project-change-plan')
            return {'stdout':b'b'*64+b'\n'}
        result=acceptance.prepare_fresh_offline_retest('/fixed/anv','/owner/key',self.root,candidate,
                    {'test_calculator.py':original_test},boundary,'synthetic-token',run,native.native_tools())
        self.assertEqual(len(calls),3)
        self.assertEqual(result['boundary']['host_paths'],boundary['host_paths']+[
            str(self.root/'retest-source/config.env'),str(self.root/'retest-owner/vault.bin')])
        self.assertEqual(boundary['host_paths'],['/owner/original/config.env'])
        self.assertEqual({name:acceptance.regular(candidate/name) for name in retained},before)
        self.assertFalse((candidate/'config.env').exists())
        with self.assertRaises((OSError,ValueError)):
            acceptance.prepare_fresh_offline_retest('/fixed/anv','/owner/key',self.root,candidate,
                    {'test_calculator.py':original_test},boundary,'synthetic-token',run,native.native_tools())
        self.assertEqual(len(calls),3)

    def test_windows_installer_diagnostic_is_closed_and_never_echoes_error_text(self):
        facts={'kind':'anv-windows-installer-refusal-1','stage':'verify-source','category':'missing-command','hresult':-2146233087}
        receipt=b'ANV_WINDOWS_INSTALL_FAILURE '+json.dumps(facts,separators=(',',':')).encode()+b'\r\n'
        self.assertEqual(acceptance.windows_installer_diagnostic(receipt),facts)
        for data in [receipt*2,receipt.replace(b'"verify-source"',b'"C:\\owner\\private"'),receipt.replace(b'-2146233087',b'true'),receipt.replace(b'-2146233087',b'4294967296'),receipt.replace(b'"kind":',b'"unknown":'),b'ANV_WINDOWS_INSTALL_FAILURE invalid']:
            with self.subTest(digest=hashlib.sha256(data).hexdigest()):
                self.assertEqual(acceptance.windows_installer_diagnostic(data),{'kind':'anv-windows-installer-diagnostic-1','observed_markers':['invalid-closed-receipt']})
        secret=b'sk-synthetic-private-diagnostic-must-not-print'
        for message,label in [(b'running scripts is disabled','execution-policy-refusal'),(b'CommandNotFoundException','command-discovery-refusal'),(b'ParserError','script-parse-refusal'),(b'Access is denied','access-refusal'),(b'unknown failure','unclassified-stderr')]:
            diagnostic=acceptance.windows_installer_diagnostic(secret+b' C:\\private\\input '+message)
            self.assertEqual(diagnostic,{'kind':'anv-windows-installer-diagnostic-1','observed_markers':[label]})
            encoded=json.dumps(diagnostic).encode()
            self.assertNotIn(secret,encoded);self.assertNotIn(b'private',encoded)

    def test_exact_fixture_blobs_ignore_crlf_working_copy_without_executing_it(self):
        repo=self.root/'repo';repo.mkdir()
        fixture=repo/'examples/online-agent/project';fixture.mkdir(parents=True)
        environment={'PATH':os.environ.get('PATH',''),'HOME':str(self.root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull}
        git=native.native_tools()['git']
        def execute(argv):
            result=subprocess.run(list(map(str,argv)),env=environment,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            return result.stdout
        execute([git,'-C',repo,'init','-q'])
        originals={name:b'raise RuntimeError("trusted fixture bytes must not execute here")\n' for name in ['calculator.py','test_calculator.py']}
        for name,data in originals.items():(fixture/name).write_bytes(data)
        execute([git,'-C',repo,'add','.'])
        execute([git,'-c','user.name=Synthetic','-c','user.email=synthetic@example.invalid','-C',repo,'commit','-qm','public fixture'])
        source=execute([git,'-C',repo,'rev-parse','HEAD']).decode().strip()
        for name,data in originals.items():(fixture/name).write_bytes(data.replace(b'\n',b'\r\n'))
        def run(argv):return {'stdout':execute(argv)}
        with mock.patch.object(acceptance,'ROOT',repo):
            actual=acceptance.committed_project_fixture(source,{'git':git},run)
        self.assertEqual(actual,originals)
        self.assertTrue(all(b'\r\n' in (fixture/name).read_bytes() for name in originals))


class OnlineOwnerPlatformTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='anv-online-owner-platform-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name).resolve()

    def test_native_process_complete_dual_capture_bounds_and_deadline(self):
        env={'PATH':os.environ.get('PATH',''),'HOME':str(self.root)}
        if os.name=='nt':env=native.native_env(self.root,native.native_tools())
        code,streams=native.bounded_native_run([sys.executable,'-I','-c',"import os;os.write(1,b'public-out');os.write(2,b'public-err')"],env,timeout=5)
        self.assertEqual(code,0);self.assertEqual(streams,{'stdout':b'public-out','stderr':b'public-err'})
        with self.assertRaises(ValueError):
            native.bounded_native_run([sys.executable,'-I','-c',"import os;os.write(1,b'x'*65536)"],env,timeout=5,limit=1024)
        with self.assertRaises((TimeoutError,subprocess.TimeoutExpired)):
            native.bounded_native_run([sys.executable,'-I','-c',"import time;time.sleep(5)"],env,timeout=.1)

    def test_complete_eof_timeout_records_closed_facts_and_still_refuses_exited_parent(self):
        env=native.native_env(self.root,native.native_tools())
        # Finite synthetic descendant deliberately retains both capture ends.
        # Parent exit is not complete EOF and cannot be relabelled success.
        child="import time;time.sleep(.5)"
        program="import subprocess,sys;subprocess.Popen([sys.executable,'-I','-c',"+repr(child)+"]);print('fixed-public-output',flush=True)"
        start=subprocess.Popen
        def exited_parent(*args,**kwargs):
            proc=start(*args,**kwargs)
            try:proc.wait(timeout=5)
            except BaseException:
                proc.kill();proc.wait(timeout=5);raise
            return proc
        # Start the deadline after the actual parent exit, so this checks held
        # descendant EOF rather than Python startup speed on a loaded runner.
        with mock.patch.object(native.subprocess,'Popen',side_effect=exited_parent),self.assertRaises(native.NativeCommandTimeout) as caught:
            native.bounded_native_run([sys.executable,'-I','-c',program],env,timeout=.15)
        facts=caught.exception.facts
        self.assertEqual(set(facts),{'kind','phase','process_exit_code','stdout_eof','stderr_eof','stdout_bytes','stderr_bytes'})
        self.assertEqual(facts['kind'],'anv-native-command-timeout-1')
        self.assertEqual(facts['phase'],'complete-eof')
        self.assertEqual(facts['process_exit_code'],0)
        self.assertFalse(facts['stdout_eof']);self.assertFalse(facts['stderr_eof'])
        self.assertGreater(facts['stdout_bytes'],0)
        self.assertNotIn('fixed-public-output',str(caught.exception))
        self.assertNotIn(str(self.root),str(caught.exception))

    def test_native_fresh_directory_is_private_before_files_and_never_adopts_existing(self):
        tools=native.native_tools()
        owner=self.root/'owner'
        native.private_directory(owner,tools)
        if os.name!='nt':self.assertEqual(owner.stat().st_mode&0o077,0)
        original=owner/'original';acceptance.write_new(original,b'original public fixture')
        before=acceptance.regular(original)
        with self.assertRaises((OSError,ValueError)):
            native.private_directory(owner,tools)
        self.assertEqual(acceptance.regular(original),before)
        self.assertEqual(set(p.name for p in owner.iterdir()),{'original'})
        # On Windows private_directory itself has already compared the exact
        # held owner/protected DACL to the native expected descriptor. Actual
        # ANV private storage and stdin provisioning have separate native tests.

    def test_windows_fresh_directory_uses_atomic_native_creator_without_shell_or_repair(self):
        owner=self.root/'windows-branch-control'
        with mock.patch.object(native,'os',SimpleNamespace(name='nt')),mock.patch.object(native,'reject_parent_aliases'),mock.patch.object(native,'_windows_private_directory',side_effect=lambda p:p.mkdir()) as create,mock.patch.object(native,'bounded_native_run',side_effect=AssertionError('ACL shell forbidden')):
            native.private_directory(owner,{})
            create.assert_called_once_with(owner)
        self.assertTrue(owner.is_dir())
        refused=self.root/'refused-windows-branch'
        with mock.patch.object(native,'os',SimpleNamespace(name='nt')),mock.patch.object(native,'reject_parent_aliases'),mock.patch.object(native,'_windows_private_directory',side_effect=ValueError('native refusal')),mock.patch.object(native,'bounded_native_run',side_effect=AssertionError('ACL shell forbidden')):
            with self.assertRaises(ValueError):native.private_directory(refused,{})
        self.assertFalse(refused.exists())

    def test_windows_fresh_directory_refuses_parent_replacement_and_retains_created_object(self):
        parent=self.root/'parent';parent.mkdir()
        owner=parent/'new-owner';retained=self.root/'retained-parent'
        def create_then_replace(path):
            path.mkdir()
            parent.rename(retained)
            parent.mkdir()
        with mock.patch.object(native,'os',SimpleNamespace(name='nt')),mock.patch.object(native,'reject_parent_aliases'),mock.patch.object(native,'_windows_private_directory',side_effect=create_then_replace):
            with self.assertRaisesRegex(ValueError,'parent identity changed'):
                native.private_directory(owner,{})
        self.assertFalse(owner.exists())
        self.assertTrue((retained/'new-owner').is_dir())

    def test_native_regular_file_retains_originals_and_refuses_hardlinks(self):
        path=self.root/'public'
        acceptance.write_new(path,b'public native bytes\n')
        first=acceptance.regular(path)
        self.assertEqual(first[0],b'public native bytes\n')
        with self.assertRaises(OSError):acceptance.write_new(path,b'overwrite')
        self.assertEqual(acceptance.regular(path),first)
        alias=self.root/'hardlink';os.link(path,alias)
        with self.assertRaises(ValueError):acceptance.regular(path)
        alias.unlink()
        after=acceptance.regular(path)
        self.assertEqual(after[0],first[0]);self.assertEqual(after[1][:-1],first[1][:-1])
        # Native link/unlink can change ctime; it is intentionally not promised.
        fd=native.open_owned_file(path)
        try:self.assertFalse(os.get_inheritable(fd))
        finally:os.close(fd)

    def test_public_windows_tool_link_policy_keeps_private_and_nondisk_refusals(self):
        # Numeric observations are inert cross-platform controls; actual Windows
        # API/path provenance still needs the native producer, not this fixture.
        native.windows_file_admission(1,True,0x80,2,0,public_tool=True)
        native.windows_file_admission(1,True,0x80,1,0)
        for values,role,reason in [
                ((1,True,0x80,2,0),False,'multiple-private-links'),
                ((1,True,0x80,0,0),True,'no-links'),
                ((3,True,0x80,2,0),True,'not-disk'),
                ((1,True,0x480,2,0),True,'reparse-point'),
                ((1,True,0x90,2,0),True,'directory'),
                ((1,False,0,0,5),True,'information-unavailable')]:
            with self.subTest(reason=reason),self.assertRaises(ValueError) as caught:
                native.windows_file_admission(*values,public_tool=role)
            prefix='Native file refused '
            self.assertTrue(str(caught.exception).startswith(prefix))
            facts=json.loads(str(caught.exception)[len(prefix):])
            self.assertEqual(facts['reason'],reason)
            self.assertEqual(facts['role'],'public-system-tool' if role else 'private-single-link')
            self.assertEqual(set(facts),{'kind','role','reason','file_type','information_ok','attributes','links','win32_error'})
            self.assertNotIn(str(self.root),str(caught.exception))
        with self.assertRaises(ValueError):native.windows_file_admission(1,True,0x80,1<<40,0,public_tool=True)

    def test_multilink_public_tool_exception_is_known_path_only_and_read_only(self):
        for path in [r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',r'C:\Program Files\PowerShell\7\pwsh.exe',r'c:\program files\git\cmd\git.exe']:
            self.assertTrue(native.known_windows_public_tool(path,r'C:\Windows'))
        for path in [r'C:\Users\owner\powershell.exe',r'C:\Users\owner\pwsh.exe',r'C:\Program Files\PowerShell\7-preview\pwsh.exe',r'D:\Program Files\Git\cmd\git.exe',r'C:\Program Files\Git\bin\git.exe']:
            self.assertFalse(native.known_windows_public_tool(path,r'C:\Windows'))
        with self.assertRaises(ValueError):native.known_windows_public_tool(r'C:\Windows\System32\..\powershell.exe',r'C:\Windows')
        with mock.patch.object(native,'os',SimpleNamespace(name='nt')),mock.patch.object(native,'windows_directory',return_value=r'C:\Windows'),mock.patch.object(native,'_open_native_file',return_value=42) as opened:
            self.assertEqual(native.open_public_tool(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'),42)
            opened.assert_called_once_with(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',public_tool=True)
        with self.assertRaises(ValueError):native._open_native_file(self.root/'unused',write=True,public_tool=True)

    def test_windows_path_input_is_explicit_local_canonical_data(self):
        self.assertEqual(str(native.plain_windows_path(r'C:\Users\owner\private\input.json')),r'C:\Users\owner\private\input.json')
        for value in [r'\\server\share\key',r'\\?\C:\key',r'C:key',r'C:\key:stream',r'C:\safe\..\key',r'C:\safe\key.',r'C:\NUL',r'C:/mixed/key']:
            with self.subTest(value=value),self.assertRaises(ValueError):native.plain_windows_path(value)

    def test_native_header_checks_are_not_execution_or_cross_arch_proof(self):
        for arch in ['amd64','arm64']:
            elf=bytearray(64);elf[:6]=b'\x7fELF\x02\x01';elf[18:20]={'amd64':62,'arm64':183}[arch].to_bytes(2,'little')
            native.validate_native_header(elf,'linux',arch)
            macho=bytearray(64);macho[:4]=b'\xcf\xfa\xed\xfe';macho[4:8]={'amd64':0x01000007,'arm64':0x0100000c}[arch].to_bytes(4,'little');macho[12:16]=(2).to_bytes(4,'little')
            native.validate_native_header(macho,'darwin',arch)
            pe=bytearray(128);pe[:2]=b'MZ';pe[60:64]=(80).to_bytes(4,'little');pe[80:84]=b'PE\x00\x00';pe[84:86]={'amd64':0x8664,'arm64':0xaa64}[arch].to_bytes(2,'little')
            native.validate_native_header(pe,'windows',arch)
            wrong='arm64' if arch=='amd64' else 'amd64'
            for raw,system in [(elf,'linux'),(macho,'darwin'),(pe,'windows')]:
                with self.assertRaises(ValueError):native.validate_native_header(raw,system,wrong)
        with self.assertRaises(ValueError):native.validate_native_header(b'public inert text','linux','amd64')

    def test_boundary_receipts_keep_windows_data_only_and_refuse_ambiguous_claims(self):
        paths=[r'C:\owner\config.env',r'C:\owner\vault.bin',r'C:\owner\unlock.key']
        facts={'kind':'anv-boundary-path-facts-1','posix_direct_open_denials':0,'windows_paths_as_data':3,'win32_open_performed':False,'common_share_anchors_checked':5}
        encode=lambda value:b'ANV_BOUNDARY_PATH_FACTS '+json.dumps(value,separators=(',',':')).encode()+b'\n'
        self.assertEqual(acceptance.boundary_path_facts(encode(facts),paths,'windows'),facts)
        for field,value in [('windows_paths_as_data',2),('win32_open_performed',True),('common_share_anchors_checked',0),('posix_direct_open_denials',True)]:
            bad=dict(facts);bad[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):acceptance.boundary_path_facts(encode(bad),paths,'windows')
        with self.assertRaises(ValueError):acceptance.boundary_path_facts(encode(facts)*2,paths,'windows')
        with self.assertRaises(ValueError):acceptance.boundary_path_facts(b'',paths,'windows')
        self.assertIsNone(acceptance.boundary_path_facts(b'legacy Linux fixture\n',['/owner/config.env'],'linux'))

    def test_missing_shared_worker_is_separate_from_local_runtime_and_test_account(self):
        args=SimpleNamespace(remote_worker=None,remote_sha=None,runtime_state=None,image='sha256:'+'a'*64,
                             policy='private-policy',policy_sha='b'*64,auth_file='private-key',auth_sha='c'*64,limited_account_attested=True)
        for observed in [{'system':'windows','elevated':False},{'system':'darwin','effective_uid':501},{'system':'linux','effective_uid':1000}]:
            remote,needed,missing,external=acceptance.execution_requirements(args,observed)
            self.assertFalse(remote);self.assertTrue(needed);self.assertEqual(missing,['remote_worker','remote_sha'])
            self.assertNotIn('runtime_state',missing);self.assertIn('required-explicit-profile',external['shared_linux_worker'])
        args.remote_worker='owner-profile';args.remote_sha='d'*64
        remote,needed,missing,external=acceptance.execution_requirements(args,{'system':'windows','elevated':False})
        self.assertTrue(remote);self.assertFalse(needed);self.assertEqual(missing,[])
        args.runtime_state='local-state'
        with self.assertRaises(ValueError):acceptance.execution_requirements(args,{'system':'windows'})


if __name__=='__main__':
    unittest.main()
