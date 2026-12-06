"""Synthetic report-format mutation controls; never native/provider evidence."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

import podman_work_finite_cancel as verifier
from test_podman_cleanup_receipt import cleanup_receipt


def encoded(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


def report_fixture():
    tx='a'*32
    binding={'transaction':tx,'image':'sha256:'+'b'*64}
    intent={'binding':binding}
    parent={'synthetic_format_only':True}
    retirement={'synthetic_format_only':True}
    records=[{'kind':kind,'sequence':i} for i,kind in enumerate(['intent','provider-gates-begin','provider-work-begin','start-ack-native','exec-create-ack','exec-start-begin'])]
    records[0]['intent']=intent
    records[3].update(parent_custody=parent,retirement=retirement)
    records[4]['execution_id']='e'*64
    raw_records=[encoded(r) for r in records]
    case='true-owner-sigterm'
    argv=['/work-probe','reviewed-change','finite-cli-owner-cancel','/synthetic/source','/synthetic/vault','/synthetic/key']
    execution={'ID':'e'*64,'ContainerID':'c'*64,'OpenStdin':False,'OpenStdout':True,'OpenStderr':True,'Running':True,
               'ProcessConfig':{'entrypoint':argv[0],'arguments':argv[1:],'tty':False,'privileged':False,'user':'65534:65534'}}
    signal={k:True for k in ['control_accepted','child_live_before_control','child_live_before_signal','signal_dispatched','joined_without_force','owner_stdout_eof','owner_stderr_eof']}
    signal.update(control_action='owner-sigterm',control_identity='unix:1:2')
    ready={k:True for k in ['guest_running_before_control','guest_post_write_marker_observed','pacing_only_no_result_or_cleanup_authority','observer_handles_closed_before_token']}
    ready.update(binding=binding,container_id='c'*64,agent_exec_id='e'*64,agent_argv=argv,exec_inspect_before_control=encoded(execution),parent_custody=parent,retirement=retirement,control_identity='unix:1:2',ready_path=verifier.READY_PATH,ready_payload_sha256=hashlib.sha256(verifier.READY_PAYLOAD).hexdigest())
    diagnostic=('ANV: guard refused: synthetic format only; Podman transaction '+tx+' returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n').encode()
    row={k:True for k in ['success','source_retained','owner_refusal','patch_withheld','owner_stdout_empty','native_original_identity_snapshot','exact_resource_sets_retained','cleanup_only_recovery_ineligible','journal_identity_and_bytes_unchanged']}
    row.update(projected=True,case=case,mode='owner-sigterm',error=False,owner_cli_exit_code=1,exit_code=1,exit_code_role='owner-refusal-not-guest-status',cleanup_completed=False,transaction=tx,
               signal_receipt=signal,owner_cli_stderr=base64.b64encode(diagnostic).decode(),owner_cli_stderr_sha256=hashlib.sha256(diagnostic).hexdigest(),guest_exec_running_snapshot=True,guest_exec_terminal_snapshot=False,
               records=raw_records,intent=intent,binding=binding,container_id='c'*64,agent_exec_id='e'*64,volume='anv-work-'+tx,
               recovery_refusal='guard refused: Podman recovery requires an unspent complete cleanup seal',finite_ready_before_control=ready,exec_inspect_snapshot=encoded(execution))
    row['cleanup_only_owner_cli_refusal']=cleanup_receipt(transaction=tx)
    row['cleanup_only_owner_cli_journal_resources_unchanged']=True
    work={k:False for k in ['qualification_pass','public_work_admitted','pty_qualified','active_cancellation_cleanup_qualified','full_product_completion']}
    work.update(classification=verifier.CLASSIFICATION,shard='finite-signed-cancel',retained_refusal_pass=True,finite_owner_cli_used=True,finite_owner_cli_sha256='d'*64,uid=0,expected_case_count=1,cases=[row])
    report={k:False for k in ['qualification_pass','public_work_admitted','active_cancellation_cleanup_qualified','full_product_completion']}
    report.update(classification=verifier.CLASSIFICATION,shard='finite-signed-cancel',retained_refusal_pass=True,uid=0,driver_sha256=hashlib.sha256(Path(verifier.__file__).read_bytes()).hexdigest(),checker_exit_code=0,work_observation=work,
                  retained_prefix_after_checker_exit={'complete_exact_namespace_after_checker_exit':True,'poison_present':False,'records':[{'raw_base64':r} for r in raw_records],'observed_record_names':[tx+'.podman-v2.'+f'{i:03d}.json' for i in range(len(records))]})
    return repack(report)


def repack(report):
    stdout=(verifier.PREFIX+json.dumps(report['work_observation'])+'\nPASS\n').encode()
    row=report['work_observation']['cases'][0]
    stderr=('ANV_PODMAN_PTY_CONTROL_ACK=owner-sigterm\nANV_PODMAN_FINITE_CASE_END='+row['case']+'\n').encode()
    for label,data in [('stdout',stdout),('stderr',stderr)]:
        report['checker_'+label+'_base64']=base64.b64encode(data).decode()
        report['checker_'+label+'_sha256']=hashlib.sha256(data).hexdigest()
    return report


class FiniteCancellationReportTests(unittest.TestCase):
    def validate(self, report):
        return verifier.validate_report(report,'finite-signed-cancel','d'*64)

    def test_synthetic_format_positive(self):
        self.assertIs(self.validate(report_fixture())['owner_stdout_empty'],True)

    def test_optimized_import_refuses_before_driver_actions(self):
        result=subprocess.run([sys.executable,'-O','-c','import podman_work_finite_cancel'],cwd=Path(verifier.__file__).parent,capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(result.stdout,b'')
        self.assertIn(b'Optimized Python cannot qualify finite owner cancellation',result.stderr)

    def test_native_shape_and_readiness_mutations_refuse(self):
        for mode in ['stdout-eof','stderr-eof','forced-join','ready-handles','ready-payload','control-identity','before-tty','before-stdin','before-running','after-tty','after-cid','namespace','captured-status','cleanup']:
            with self.subTest(mode=mode):
                report=copy.deepcopy(report_fixture())
                row=report['work_observation']['cases'][0]
                ready=row['finite_ready_before_control']
                if mode in ['stdout-eof','stderr-eof','forced-join']:
                    row['signal_receipt'][{'stdout-eof':'owner_stdout_eof','stderr-eof':'owner_stderr_eof','forced-join':'joined_without_force'}[mode]]=False
                elif mode=='ready-handles': ready['observer_handles_closed_before_token']=False
                elif mode=='ready-payload': ready['ready_payload_sha256']='0'*64
                elif mode=='control-identity': ready['control_identity']='unix:3:4'
                elif mode.startswith(('before-','after-')):
                    target=ready if mode.startswith('before-') else row
                    key='exec_inspect_before_control' if mode.startswith('before-') else 'exec_inspect_snapshot'
                    execution=json.loads(base64.b64decode(target[key]))
                    if mode.endswith('-tty'): execution['ProcessConfig']['tty']=True
                    elif mode.endswith('-stdin'): execution['OpenStdin']=True
                    elif mode.endswith('-running'): execution['Running']=False
                    else: execution['ContainerID']='f'*64
                    target[key]=encoded(execution)
                elif mode=='namespace': report['retained_prefix_after_checker_exit']['observed_record_names']=[]
                elif mode=='captured-status': row['exit_code_role']='verified-guest-status'
                else: row['cleanup_completed']=True
                with self.assertRaises((AssertionError,ValueError,KeyError,TypeError)):
                    self.validate(repack(report))

    def test_checker_raw_hash_cannot_be_relabelled(self):
        report=report_fixture()
        report['checker_stdout_sha256']='0'*64
        with self.assertRaises(AssertionError): self.validate(report)

    def test_guest_stderr_cannot_supply_owner_receipt(self):
        report=report_fixture()
        row=report['work_observation']['cases'][0]
        data=b'ANV_FINITE_CANCEL_GUEST_STDERR\n'+base64.b64decode(row['owner_cli_stderr'])
        row['owner_cli_stderr']=base64.b64encode(data).decode()
        row['owner_cli_stderr_sha256']=hashlib.sha256(data).hexdigest()
        with self.assertRaises(AssertionError): self.validate(repack(report))


if __name__=='__main__':
    unittest.main()
