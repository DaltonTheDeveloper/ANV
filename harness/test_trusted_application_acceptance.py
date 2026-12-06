"""Inert oracles and argv controls, not native/secret application acceptance."""
import base64
import copy
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import trusted_application_acceptance as app


def canonical(value):return json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()


class TrustedApplicationControls(unittest.TestCase):
    def setUp(self):
        self.worker={'machine':'1'*32,'boot':'11111111-2222-3333-4444-555555555555','architecture':'amd64',
                     'worker_sha256':'b'*64,'config_sha256':'c'*64}
        self.description={'kind':'anv-guarded-application-description-1','worker':self.worker,'backend':'docker',
            'image':'sha256:'+'d'*64,'manifest_sha256':'e'*64,'authority_sha256':'f'*64,'data_keys':['APP_A','APP_B']}
        self.argv=['/application','--case','A','--challenge','1'*32]
        self.plan={'kind':'anv-guarded-application-plan-1','version':1,
            'root':{'os':'linux','architecture':'amd64','identity':'native-test-root','authority_sha256':'f'*64,'vault_sha256':'9'*64},
            'worker_profile_sha256':'a'*64,'worker':self.worker,'backend':'docker','image':self.description['image'],
            'manifest_sha256':'e'*64,'profile':'guarded-env-application-1','argv':self.argv,'keys':['APP_A'],
            'network':'none','input':'none','output':'discard','artifacts':'none','expires_unix':int(time.time())+60,'nonce':'8'*64}

    def validate_plan(self,value):
        return app.validate_plan(canonical(value),'a'*64,self.description,'f'*64,'9'*64,self.argv,['APP_A'],'amd64')

    def test_exact_status_requires_expected_code_footer_and_stderr(self):
        app.assert_status(0,{'stdout':app.SUCCEEDED,'stderr':b''},True)
        app.assert_status(2,{'stdout':app.FAILED,'stderr':b''},False)
        for code,out,err,success in [(1,app.SUCCEEDED,app.REFUSAL,True),(0,app.FAILED,b'',False),
            (1,b'',app.REFUSAL,False),(1,b'prefix '+app.FAILED,app.REFUSAL,False),
            (1,app.FAILED,app.REFUSAL,False),(2,app.FAILED,app.REFUSAL,False),
            (1,app.FAILED+b'late\n',app.REFUSAL,False),(0,app.SUCCEEDED,b'warning\n',True)]:
            with self.subTest(code=code,out=out),self.assertRaises(app.Refused):
                app.assert_status(code,{'stdout':out,'stderr':err},success)

    def test_public_plan_is_bound_to_exact_root_worker_keys_and_policy(self):
        self.validate_plan(self.plan)
        mutations=[lambda p:p.update(kind='anv-public-work-1'),lambda p:p.update(keys=['APP_B']),
            lambda p:p.update(argv=['/bin/sh']),lambda p:p.update(worker_profile_sha256='0'*64),
            lambda p:p.update(network='bridge'),lambda p:p.update(output='capture'),
            lambda p:p['root'].update(vault_sha256='0'*64),lambda p:p['root'].update(authority_sha256='0'*64),
            lambda p:p.update(expires_unix=int(time.time())-1),lambda p:p.update(unexpected=True)]
        for mutate in mutations:
            p=copy.deepcopy(self.plan);mutate(p)
            with self.subTest(plan=p),self.assertRaises(app.Refused):self.validate_plan(p)
        with self.assertRaises(app.Refused):app.closed_json(b'{"kind":1,"kind":2}')
        for raw in [b'a'*64,b'a'*64+b'\n\n',b' '+b'a'*64+b'\n',b'A'*64+b'\n',b'a'*64+b'\r\n']:
            with self.subTest(raw=raw),self.assertRaises(app.Refused):app.bare_digest(raw)
        self.assertEqual(app.bare_digest(b'a'*64+b'\n'),'a'*64)

    def test_public_synthetic_formulas_preserve_crlf_unicode_without_raw_lines(self):
        values=app.synthetic_values('1'*32)
        self.assertEqual(values['APP_A'],'ANV synthetic A\nchallenge='+'1'*32+'\r\nmultiline=α雪🙂\n')
        self.assertEqual(values['APP_B'],'ANV synthetic B\r\nchallenge='+'1'*32+'\nmultiline=β水🚀\r\n')
        raw=app.dotenv(values)
        self.assertEqual(raw.count(b'\n'),2)
        self.assertIn('α雪🙂'.encode(),raw);self.assertIn(b'\\r\\n',raw)
        recovered={line.split('=',1)[0]:json.loads(line.split('=',1)[1]) for line in raw.decode().splitlines()}
        self.assertEqual(recovered,values)

    def test_image_admission_precedes_every_value_generation(self):
        accepted=SimpleNamespace(report={});events=[]
        def inspect(*args):events.append('image')
        def random(n):
            self.assertEqual(events[:2],['image','image']);events.append('random')
            return ('1' if events.count('random')==1 else '2')*(2*n)
        with mock.patch.object(app,'image_check',side_effect=inspect),mock.patch.object(app.secrets,'token_hex',side_effect=random):
            _,_,values=app.prepare_values(accepted,Path('/docker'),'image','agent','manifest')
        self.assertEqual(set(values),{'APP_A','APP_B','APP_UNSELECTED'})
        with mock.patch.object(app,'image_check',side_effect=app.Refused()),\
             mock.patch.object(app.secrets,'token_hex',side_effect=AssertionError('Values generated before image check')),self.assertRaises(app.Refused):
            app.prepare_values(accepted,Path('/docker'),'image','agent','manifest')

    def test_native_control_requires_real_liveness_both_sides_and_cleanup(self):
        v={'kind':'anv-guarded-application-native-overlap-1','image':'image','agent_image':'agent','manifest_sha256':'manifest',
           'application_child_live_before':True,'application_child_live_after':True,'agent_controls_passed':True,
           'normal_cleanup_checked':True,'values_sent_to_agent':False,'result_authority':False,'native_host_launch':False}
        app.validate_native(canonical(v),'image','agent','manifest')
        for name in ['application_child_live_before','application_child_live_after','agent_controls_passed','normal_cleanup_checked']:
            changed=dict(v,**{name:False})
            with self.subTest(name=name),self.assertRaises(app.Refused):app.validate_native(canonical(changed),'image','agent','manifest')
        with self.assertRaises(app.Refused):app.validate_native(canonical(dict(v,values_sent_to_agent=True)),'image','agent','manifest')
        with self.assertRaises(app.Refused):app.validate_native(canonical(v),'wrong','agent','manifest')

    def test_native_marker_matches_actual_go_test_log_framing_only(self):
        marker=b'    application_acceptance_linux_test.go:346: ANV_TRUSTED_APPLICATION_NATIVE_OVERLAP_PASS\n'
        footer=b'--- PASS: TestTrustedApplicationNativeOverlap (60.03s)\nPASS\n'
        raw=b'=== RUN   TestTrustedApplicationNativeOverlap\n'+marker+footer
        app.assert_native_output(raw)
        for bad in [raw.replace(marker,app.NATIVE_MARKER),raw.replace(marker,b'prefix '+marker),
                    raw.replace(marker,marker+marker),raw.replace(marker,marker+app.NATIVE_MARKER),
                    raw.replace(marker,marker.replace(b':346:',b':0:')),raw+b'late\n',
                    raw.replace(b'--- PASS:',b'--- SKIP:'),raw.replace(b'--- PASS:',b'--- FAIL:')]:
            with self.subTest(bad=bad),self.assertRaises(app.Refused):app.assert_native_output(bad)

    def test_owner_file_custody_refuses_before_read_and_retains_native_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'owner';path.write_bytes(b'owned inert input');path.chmod(0o600)
            raw,identity=app.owner_file(path,os.getuid())
            self.assertEqual(raw,b'owned inert input');self.assertEqual(identity[3],os.getuid())
            with mock.patch.object(app.os,'read',side_effect=AssertionError('Read foreign-owner bytes')),self.assertRaises(app.Refused):
                app.owner_file(path,os.getuid()+1)
            path.chmod(0o644)
            with self.assertRaises(app.Refused):app.owner_file(path,os.getuid())
            app.owner_file(path,os.getuid(),mode=0o644)
            alias=Path(temporary)/'alias';alias.symlink_to(path)
            with self.assertRaises(OSError):app.owner_file(alias,os.getuid(),mode=0o644)

    def test_command_argv_and_captures_never_publish_value_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            args=SimpleNamespace(owner_uid=1000,owner_gid=1000,image='image',agent_image='agent',manifest_sha='manifest',
                binary_sha='binary',installer_sha='installer',guard_control_sha='control')
            accepted=app.Acceptance(Path(temporary),args);accepted.sensitive=[b'fixture-value\nprivate']
            with mock.patch.object(app,'bounded_native_run',side_effect=AssertionError('Leaking argv launched')),self.assertRaises(app.Refused):
                accepted.command('inert',['tool','fixture-value\nprivate'])
            with mock.patch.object(app,'bounded_native_run',return_value=(0,{'stdout':b'fixture-value\nprivate','stderr':b''})),self.assertRaises(app.Refused):
                accepted.command('inert',['tool'])
            self.assertEqual(list(accepted.admin.iterdir()),[])
            accepted.report['unexpected']='fixture-value\nprivate'
            with self.assertRaises(app.Refused):accepted.publish()
            self.assertFalse((Path(temporary)/'public-trusted-application-acceptance.json').exists())

    def test_installer_is_isolated_and_role_arguments_are_exact(self):
        args=SimpleNamespace(binary_sha='b'*64,image='sha256:'+'d'*64,manifest_sha='e'*64,port=2223)
        actual=app.installer_arguments(Path('/usr/bin/python3'),Path('/admin/install.py'),Path('/admin/anv'),args,
            Path('/admin/transport.pub'),Path('/admin/authority.pub'),'f'*64)
        self.assertEqual(actual[:3],[Path('/usr/bin/python3'),'-I',Path('/admin/install.py')])
        options=dict(zip(actual[3:-1:2],actual[4:-1:2]))
        self.assertEqual(options,{'--role':'application','--binary':Path('/admin/anv'),'--binary-sha':'b'*64,
            '--image':'sha256:'+'d'*64,'--transport-public-key':Path('/admin/transport.pub'),
            '--application-authority':Path('/admin/authority.pub'),'--application-authority-sha':'f'*64,
            '--application-manifest':'e'*64,'--application-data-keys':'APP_A,APP_B','--listen-address':'127.0.0.1','--port':'2223'})
        self.assertEqual(actual[-1],'--activate');self.assertNotIn('--online-policy',actual)

    def test_only_private_transport_seed_is_added_to_public_channel_filter(self):
        seed=b's'*32
        raw=canonical({'kind':'anv-trusted-application-transport-key-1','seed':base64.b64encode(seed).decode()})
        self.assertEqual(app.transport_seed(raw),seed)
        for value in [{'kind':'anv-public-transport-key-1','seed':base64.b64encode(seed).decode()},
                      {'kind':'anv-trusted-application-transport-key-1','seed':base64.b64encode(b'x'*31).decode()},
                      {'kind':'anv-trusted-application-transport-key-1','seed':base64.b64encode(seed).decode(),'extra':True}]:
            with self.subTest(value=value),self.assertRaises(app.Refused):app.transport_seed(canonical(value))

    def test_early_failure_publication_is_readable_without_exposing_private_children(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);output.chmod(0o700)
            args=SimpleNamespace(owner_uid=1000,owner_gid=1000,image='image',agent_image='agent',manifest_sha='manifest',
                binary_sha='binary',installer_sha='installer',guard_control_sha='control')
            accepted=app.Acceptance(output,args)
            accepted.report['stage']='public-image-inspection'
            accepted.publish()
            self.assertEqual(output.stat().st_mode&0o777,0o755)
            self.assertEqual(accepted.admin.stat().st_mode&0o777,0o700)
            receipt=output/'public-trusted-application-acceptance.json'
            self.assertEqual(receipt.stat().st_mode&0o777,0o644)
            value=json.loads(receipt.read_bytes())
            self.assertFalse(value['qualification_pass'])
            self.assertEqual(value['stage'],'public-image-inspection')

    def test_new_signing_and_transport_seeds_are_filtered_but_public_half_is_allowed(self):
        with tempfile.TemporaryDirectory() as temporary:
            args=SimpleNamespace(owner_uid=1000,owner_gid=1000,image='image',agent_image='agent',manifest_sha='manifest',
                binary_sha='binary',installer_sha='installer',guard_control_sha='control')
            accepted=app.Acceptance(Path(temporary),args)
            signing_seed=b's'*32;public=b'p'*32;transport=b't'*32
            accepted.protect_owner_material(b'u'*32,signing_seed+public)
            accepted.protect_transport(canonical({'kind':'anv-trusted-application-transport-key-1',
                                                'seed':base64.b64encode(transport).decode()}))
            for secret in [b'u'*32,signing_seed+public,signing_seed,transport]:
                for value in [secret,secret.hex().encode(),base64.b64encode(secret)]:
                    with self.subTest(value=value),self.assertRaises(app.Refused):accepted.scan(value)
            accepted.scan(public);accepted.scan(base64.b64encode(public))

    def test_public_refs_stricter_umask_mode_is_retained_without_repair(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'project.anv'
            previous=os.umask(0o077)
            try:
                with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644),'wb') as f:
                    f.write(b'APP_A=anv://APP_A\n')
            finally:os.umask(previous)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            raw,identity=app.public_reference_file(path,os.getuid())
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(app.owner_file(path,os.getuid(),len(raw),identity[2]&0o777),(raw,identity))
            path.chmod(0o644);app.public_reference_file(path,os.getuid())
            for mode in [0o604,0o640,0o666]:
                path.chmod(mode)
                with self.subTest(mode=mode),self.assertRaises(app.Refused):app.public_reference_file(path,os.getuid())


class RefusalHintControls(unittest.TestCase):
    def setUp(self):
        self.hint={'kind':'anv-guarded-application-failure-1','client_stage':'ready-frame','stderr_seen':True,
                   'worker_stage':'guard-prepare','guard_stage':'bootstrap-ready-binding'}

    def stderr(self,value=None):
        return app.FAILURE_PREFIX+canonical(self.hint if value is None else value)+b'\n'+app.REFUSAL

    def test_actual_owner_record_shape_is_failed_observation_only(self):
        self.assertEqual(app.refusal_hint(1,{'stdout':b'','stderr':self.stderr()}),self.hint)
        local=dict(self.hint,client_stage='profile',stderr_seen=False,worker_stage='unavailable',guard_stage='unavailable')
        self.assertEqual(app.refusal_hint(1,{'stdout':b'','stderr':self.stderr(local)}),local)
        producer=(b'ANV_TRUSTED_APPLICATION_FAILURE {"kind":"anv-guarded-application-failure-1",'
                  b'"client_stage":"profile","stderr_seen":false,"worker_stage":"unavailable",'
                  b'"guard_stage":"unavailable"}\n'+app.REFUSAL)
        self.assertEqual(app.refusal_hint(1,{'stdout':b'','stderr':producer}),local)
        for code in [0,2,True,None]:
            self.assertIsNone(app.refusal_hint(code,{'stdout':b'','stderr':self.stderr()}))
        self.assertIsNone(app.refusal_hint(1,{'stdout':app.FAILED,'stderr':self.stderr()}))
        self.assertIsNone(app.refusal_hint(1,{'stdout':b'','stderr':app.REFUSAL}))
        for succeeded,code in [(True,0),(False,2)]:
            with self.assertRaises(app.Refused):
                app.assert_status(code,{'stdout':app.SUCCEEDED if succeeded else app.FAILED,'stderr':self.stderr()},succeeded)

    def test_exact_framing_key_order_and_canonical_bytes_required(self):
        good=self.stderr()
        reversed_keys=dict(reversed(list(self.hint.items())))
        wrong_order=app.FAILURE_PREFIX+canonical(reversed_keys)+b'\n'+app.REFUSAL
        duplicate=app.FAILURE_PREFIX+canonical(self.hint)[:-1]+b',"client_stage":"ready-frame"}\n'+app.REFUSAL
        worker=b'ANV_TRUSTED_APPLICATION_WORKER_FAILURE '+canonical({'kind':'anv-guarded-application-worker-failure-1',
                'worker_stage':'guard-prepare','guard_stage':'bootstrap-ready-binding'})+b'\n'+app.REFUSAL
        for raw in [b'prefix '+good,good+b'late\n',app.REFUSAL+good,good.replace(b'\nANV:',b'\n\nANV:'),
                    good.replace(b'\nANV:',b'\r\nANV:'),good+good,wrong_order,duplicate,worker,
                    good.replace(b'"ready-frame"',b'"ready-\\u0066rame"'),
                    app.FAILURE_PREFIX+json.dumps(self.hint,indent=2).encode()+b'\n'+app.REFUSAL]:
            with self.subTest(raw=raw):self.assertIsNone(app.refusal_hint(1,{'stdout':b'','stderr':raw}))

    def test_unknown_fields_types_enums_and_oversize_are_not_propagated(self):
        variants=[dict(self.hint,extra='arbitrary private text'),dict(self.hint,kind='anv-other-domain-1'),
                  dict(self.hint,stderr_seen=1),dict(self.hint,stderr_seen=None),
                  dict(self.hint,client_stage=None),dict(self.hint,worker_stage=[]),
                  dict(self.hint,guard_stage={'private':'text'})]
        for field in ['client_stage','worker_stage','guard_stage']:
            variants.append(dict(self.hint,**{field:'unknown-future-stage'}))
        for value in variants:
            with self.subTest(value=value):self.assertIsNone(app.refusal_hint(1,{'stdout':b'','stderr':self.stderr(value)}))
        huge=app.FAILURE_PREFIX+b' '*513+b'\n'+app.REFUSAL
        with mock.patch.object(app,'closed_json',side_effect=AssertionError('Oversize decode')):
            self.assertIsNone(app.refusal_hint(1,{'stdout':b'','stderr':huge}))
        for raw in [app.FAILURE_PREFIX+b'\xff\n'+app.REFUSAL,app.FAILURE_PREFIX+b'{\n'+app.REFUSAL]:
            self.assertIsNone(app.refusal_hint(1,{'stdout':b'','stderr':raw}))

    def test_every_frozen_enum_is_recognized_without_phase_authority(self):
        for field,allowed in [('client_stage',app.CLIENT_FAILURE_STAGES),('worker_stage',app.WORKER_FAILURE_STAGES),
                              ('guard_stage',app.GUARD_FAILURE_STAGES)]:
            for stage in allowed:
                value=dict(self.hint,**{field:stage})
                self.assertEqual(app.refusal_hint(1,{'stdout':b'','stderr':self.stderr(value)}),value)
        self.assertNotIn('ready',self.hint);self.assertNotIn('cleanup_authority',self.hint)

    def test_command_keeps_scans_before_optional_enum_propagation_and_never_raw_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            args=SimpleNamespace(owner_uid=1000,owner_gid=1000,image='image',agent_image='agent',manifest_sha='manifest',
                binary_sha='binary',installer_sha='installer',guard_control_sha='control')
            accepted=app.Acceptance(Path(temporary),args)
            with mock.patch.object(app,'bounded_native_run',return_value=(1,{'stdout':b'','stderr':self.stderr()})):
                accepted.command('selected-a-run',['inert'])
            self.assertEqual(accepted.commands[-1]['refusal_hint'],self.hint)
            self.assertFalse(accepted.report['qualification_pass'])
            self.assertEqual(list(accepted.admin.iterdir()),[])
            # A recognized enum string is used solely as an inert leak canary:
            # the existing scan must run before even a valid hint is attached.
            accepted.sensitive=[b'bootstrap-ready-binding']
            with mock.patch.object(app,'bounded_native_run',return_value=(1,{'stdout':b'','stderr':self.stderr()})),self.assertRaises(app.Refused):
                accepted.command('selected-a-run',['inert'])
            self.assertNotIn('refusal_hint',accepted.commands[-1])


if __name__=='__main__':unittest.main()
