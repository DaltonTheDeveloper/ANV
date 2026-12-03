"""Root fixture only: actual finite CLI refusal and strict post-checker retention.

No terminal, guest helper, provider mutation, recovery or cleanup is supplied by
this driver. The original Go owner test controls its own exact live CLI child.
"""
if not __debug__:
    raise RuntimeError('Optimized Python cannot qualify finite owner cancellation')

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from podman_work_pty import complete_retained_journal
from podman_cleanup_receipt import UNSPENT_REFUSAL, validate_cleanup_receipt

CLASSIFICATION = 'ACTUAL_NATIVE_PODMAN_FINITE_CANCEL_RETAINED_REFUSAL_ONLY'
PREFIX = 'ANV_PODMAN_WORK_NORMAL_OBSERVATION='
READY_PATH = 'anv-finite-ready'
READY_PAYLOAD = b'ANV finite guest writes completed\n'


def validate_report(report, shard, cli_sha256):
    assert shard in ['finite-legacy-cancel', 'finite-signed-cancel']
    assert report['classification']==CLASSIFICATION and report['shard']==shard
    assert report['qualification_pass'] is False and report['retained_refusal_pass'] is True
    assert all(report[k] is False for k in ['public_work_admitted','active_cancellation_cleanup_qualified','full_product_completion'])
    assert type(report['uid']) is int and report['uid']==0
    assert report['driver_sha256']==hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    stdout=base64.b64decode(report['checker_stdout_base64'],validate=True)
    stderr=base64.b64decode(report['checker_stderr_base64'],validate=True)
    assert len(stdout)+len(stderr)<=2<<20
    assert hashlib.sha256(stdout).hexdigest()==report['checker_stdout_sha256'] and hashlib.sha256(stderr).hexdigest()==report['checker_stderr_sha256']
    assert report['checker_exit_code']==0 and type(report['checker_exit_code']) is int and not report.get('fixture_forced_termination',False)
    work=report['work_observation']
    parsed=[json.loads(line[len(PREFIX):]) for line in stdout.decode().splitlines() if line.startswith(PREFIX)]
    assert len(parsed)==1 and parsed[0]==work
    assert work['classification']==CLASSIFICATION and work['shard']==shard and work['retained_refusal_pass'] is True and work['qualification_pass'] is False
    assert all(work[k] is False for k in ['public_work_admitted','pty_qualified','active_cancellation_cleanup_qualified','full_product_completion'])
    assert work['finite_owner_cli_used'] is True and work['finite_owner_cli_sha256']==cli_sha256
    assert type(work['uid']) is int and work['uid']==0 and type(work['expected_case_count']) is int and work['expected_case_count']==1 and len(work['cases'])==1
    row=work['cases'][0]
    assert type(row['projected']) is bool and row['projected'] is (shard=='finite-signed-cancel')
    assert row['case']==str(row['projected']).lower()+'-owner-sigterm' and row['mode']=='owner-sigterm' and row['error'] is False
    assert type(row['owner_cli_exit_code']) is int and type(row['exit_code']) is int and row['owner_cli_exit_code']==row['exit_code']==1 and row['exit_code_role']=='owner-refusal-not-guest-status'
    assert all(row[k] is True for k in ['success','source_retained','owner_refusal','patch_withheld','owner_stdout_empty','native_original_identity_snapshot','exact_resource_sets_retained','cleanup_only_recovery_ineligible','journal_identity_and_bytes_unchanged'])
    assert row['cleanup_completed'] is False and 'manual_patch_tree_verified' not in row and 'patch_sha256' not in row
    assert row['cleanup_only_owner_cli_journal_resources_unchanged'] is True
    _, cleanup_error = validate_cleanup_receipt(row['cleanup_only_owner_cli_refusal'], row['transaction'], False)
    assert cleanup_error == UNSPENT_REFUSAL
    signal=row['signal_receipt']
    assert signal['control_action']=='owner-sigterm' and all(signal[k] is True for k in ['control_accepted','child_live_before_control','child_live_before_signal','signal_dispatched','joined_without_force','owner_stdout_eof','owner_stderr_eof'])
    assert stderr.splitlines()==[b'ANV_PODMAN_PTY_CONTROL_ACK=owner-sigterm',('ANV_PODMAN_FINITE_CASE_END='+row['case']).encode()]
    diagnostic=base64.b64decode(row['owner_cli_stderr'],validate=True)
    assert len(diagnostic)<=8192 and diagnostic.count(b'\n')==1 and hashlib.sha256(diagnostic).hexdigest()==row['owner_cli_stderr_sha256']
    assert diagnostic.startswith(b'ANV: guard refused:') and diagnostic.endswith(('; Podman transaction '+row['transaction']+' returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n').encode())
    assert b'ANV_FINITE_CANCEL_GUEST_STDERR' not in diagnostic and b'ANV_REVIEWED_FINITE_STDERR' not in diagnostic
    assert row['guest_exec_running_snapshot'] is (not row['guest_exec_terminal_snapshot']) and type(row['guest_exec_running_snapshot']) is bool and type(row['guest_exec_terminal_snapshot']) is bool
    retained=report['retained_prefix_after_checker_exit']
    assert retained['complete_exact_namespace_after_checker_exit'] is True and retained['poison_present'] is False and [r['raw_base64'] for r in retained['records']]==row['records']
    assert retained['observed_record_names']==[row['transaction']+'.podman-v2.'+f'{i:03d}.json' for i in range(len(row['records']))]
    records=[json.loads(base64.b64decode(raw,validate=True)) for raw in row['records']]
    assert [r['sequence'] for r in records]==list(range(len(records))) and records[2]['kind']=='provider-work-begin'
    assert not any(r['kind'] in ['work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done'] or r['kind'].startswith('exec-resize-') for r in records)
    agent=next(r for r in reversed(records) if r['kind']=='exec-create-ack')
    assert agent['execution_id']==row['agent_exec_id'] and records[-1]['kind']=='exec-start-begin' and not any(r['kind']=='exec-terminal-ack' for r in records[agent['sequence']+1:])
    assert records[0]['intent']==row['intent'] and row['intent']['binding']==row['binding'] and row['binding']['transaction']==row['transaction']
    assert row['volume']=='anv-work-'+row['transaction'] and row['recovery_refusal']=='guard refused: Podman recovery requires an unspent complete cleanup seal'
    ready=row['finite_ready_before_control']
    assert all(ready[k] is True for k in ['guest_running_before_control','guest_post_write_marker_observed','pacing_only_no_result_or_cleanup_authority','observer_handles_closed_before_token'])
    assert ready['ready_path']==READY_PATH and ready['ready_payload_sha256']==hashlib.sha256(READY_PAYLOAD).hexdigest()
    assert ready['binding']==row['binding'] and ready['container_id']==row['container_id'] and ready['agent_exec_id']==row['agent_exec_id'] and ready['control_identity']==signal['control_identity']
    argv=ready['agent_argv']
    assert type(argv) is list and len(argv)==6 and all(type(a) is str for a in argv) and argv[:3]==['/work-probe','reviewed-change','finite-cli-owner-cancel']
    for encoded,before_control in [(ready['exec_inspect_before_control'],True),(row['exec_inspect_snapshot'],False)]:
        raw=base64.b64decode(encoded,validate=True)
        assert len(raw)<=65536
        execution=json.loads(raw)
        assert execution['ID']==row['agent_exec_id'] and execution['ContainerID']==row['container_id'] and execution['OpenStdin'] is False and execution['OpenStdout'] is True and execution['OpenStderr'] is True
        config=execution['ProcessConfig']
        assert config['entrypoint']==argv[0] and config['arguments']==argv[1:] and config['tty'] is False and config['privileged'] is False and config['user']=='65534:65534'
        assert execution['Running'] is (True if before_control else row['guest_exec_running_snapshot']) and type(execution['Running']) is bool
    native=[r for r in records if r['kind']=='start-ack-native']
    assert len(native)==1 and ready['parent_custody']==native[0]['parent_custody'] and ready['retirement']==native[0]['retirement']
    return row


def main():
    assert __debug__ and os.geteuid()==0 and len(sys.argv)==2 and os.path.isabs(sys.argv[1])
    shard=os.environ['ANV_PODMAN_WORK_SHARD']
    assert shard in ['finite-legacy-cancel','finite-signed-cancel']
    env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'}
    for name in ['ANV_PODMAN_SERVICE_PROFILE','ANV_PODMAN_WORK_IMAGE','ANV_PODMAN_WORK_CLI','ANV_PODMAN_WORK_SHARD']:
        assert os.environ.get(name)
        env[name]=os.environ[name]
    report={'classification':CLASSIFICATION,'shard':shard,'uid':os.geteuid(),
            'qualification_pass':False,'retained_refusal_pass':False,'public_work_admitted':False,
            'active_cancellation_cleanup_qualified':False,'full_product_completion':False,
            'driver_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    process=None
    out=err=b''
    stage='checker-run'
    try:
        process=subprocess.Popen([sys.argv[1],'-test.run=^TestPodmanWorkNormalNative$','-test.count=1','-test.v'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,close_fds=True)
        out,err=process.communicate(timeout=940)
        assert len(out)+len(err)<=2<<20 and process.returncode==0
        stage='work-report'
        rows=[json.loads(line[len(PREFIX):]) for line in out.decode().splitlines() if line.startswith(PREFIX)]
        assert len(rows)==1 and rows[0]['retained_refusal_pass'] is True and len(rows[0]['cases'])==1
        report['work_observation']=rows[0]
        stage='post-exit-retention'
        row=rows[0]['cases'][0]
        report['retained_prefix_after_checker_exit']=complete_retained_journal(row['runtime_state'],row)
        report['retained_refusal_pass']=True
    except Exception as error:
        report['error_type']=type(error).__name__
        report['error_stage']=stage
    finally:
        if process is not None and process.poll() is None:
            report['fixture_forced_termination']=True
            process.terminate()
            try:
                out,err=process.communicate(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                out,err=process.communicate(timeout=12)
        for label,data in [('stdout',out),('stderr',err)]:
            assert len(data)<=2<<20
            report['checker_'+label+'_base64']=base64.b64encode(data).decode()
            report['checker_'+label+'_sha256']=hashlib.sha256(data).hexdigest()
        report['checker_exit_code']=None if process is None else process.returncode
    if report['retained_refusal_pass']:
        try:
            validate_report(report,shard,hashlib.sha256(Path(env['ANV_PODMAN_WORK_CLI']).read_bytes()).hexdigest())
        except Exception as error:
            report['retained_refusal_pass']=False
            report['error_type']=type(error).__name__
            report['error_stage']='final-validation'
    raw=json.dumps(report,sort_keys=True).encode()
    assert len(raw)<=2<<20
    print(raw.decode())
    return 0 if report['retained_refusal_pass'] else 1


if __name__=='__main__':
    raise SystemExit(main())
