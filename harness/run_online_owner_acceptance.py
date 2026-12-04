"""Run explicit real-agent acceptance, publishing only fixed public metadata."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import stat
import re

from online_worker_fixture import validate_ready_probe_failure, READY_PROBE_REFUSAL, READY_PROBE_PREFIX

ROOT=Path(__file__).resolve().parent.parent
STAGES={'inputs','administrator-config','owner-transport-key','fixed-ssh-peer',
        'administrator-description','owner-pinned-profile','owner-real-agent-workflow','owned-peer-join','complete',
        'openssh-forced-command','owner-capability-probe','owned-openssh-join'}


def bounded_file(path,limit=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        assert stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 0<=first.st_size<=limit
        raw=bytearray()
        while len(raw)<=limit:
            part=os.read(fd,min(65536,limit+1-len(raw)))
            if not part:break
            raw.extend(part)
        assert len(raw)==first.st_size and identity(first)==identity(os.fstat(fd))
        return bytes(raw)
    finally:os.close(fd)


def verify_openssh_join(value,binary_sha):
    required={'classification','transport','active','binary_sha256','listener_joined',
              'unknown_or_adopted_children','service_account_removed','sudoers_removed',
              'fixture_modified_global_sshd_or_default_keys','full_product_completion',
              'vm_or_no_share_qualification','created_worker_config_removed'}
    assert isinstance(value,dict) and set(value)==required
    assert value['classification']=='ACTUAL_OPENSSH_OWNED_LISTENER_AND_SERVICE_CLOSED'
    assert value['transport']=='openssh-forced-command' and value['binary_sha256']==binary_sha
    assert type(value['active']) is int and value['active']==0
    for name in ['listener_joined','service_account_removed','sudoers_removed','created_worker_config_removed']:
        assert value[name] is True
    for name in ['unknown_or_adopted_children','fixture_modified_global_sshd_or_default_keys',
                 'full_product_completion','vm_or_no_share_qualification']:
        assert value[name] is False


def verify_owner_command_failure(value):
    fields={'kind','stage','outcome','exit_code','capture_within_bound','stdout_bytes','stdout_sha256',
            'stderr_bytes','stderr_sha256','result_authority','cleanup_authority','actual_model_executed','full_product_completion'}
    assert isinstance(value,dict) and set(value) in (fields,fields|{'probe_failure'})
    assert value['kind']=='anv-owner-command-failure-1'
    assert value['stage'] in {'owner-transport-key','owner-pinned-profile','owner-capability-probe'}
    assert value['outcome'] in {'exit-refused','stderr-refused','capture-bound-exceeded','timed-out-outcome-unknown','launch-or-join-failed-unknown'}
    for name in ['result_authority','cleanup_authority','actual_model_executed','full_product_completion']:
        assert value[name] is False
    code=value['exit_code']
    assert code is None or type(code) is int and -255<=code<=255
    assert (code is None)==(value['outcome'] in {'timed-out-outcome-unknown','launch-or-join-failed-unknown'})
    assert type(value['capture_within_bound']) is bool
    for name in ['stdout','stderr']:
        count,digest=value[name+'_bytes'],value[name+'_sha256']
        if value['capture_within_bound']:
            assert type(count) is int and 0<=count<=1<<20
            assert isinstance(digest,str) and re.fullmatch('[0-9a-f]{64}',digest)
        else:assert count is None and digest is None
    if value['capture_within_bound']:assert value['stdout_bytes']+value['stderr_bytes']<=1<<20
    if value['outcome']=='capture-bound-exceeded':assert value['capture_within_bound'] is False
    if value['outcome']=='exit-refused':assert code!=0 and value['capture_within_bound'] is True
    if value['outcome']=='stderr-refused':assert code==0 and value['capture_within_bound'] is True and value['stderr_bytes']>0
    if 'probe_failure' in value:
        validate_ready_probe_failure(value['probe_failure'])
        assert value['stage']=='owner-capability-probe' and value['outcome']=='exit-refused' and code==1
        assert value['capture_within_bound'] is True and value['stdout_bytes']==0 and value['stderr_bytes']<=4096
        assert value['stdout_sha256']==hashlib.sha256(b'').hexdigest()
        raw=READY_PROBE_REFUSAL+READY_PROBE_PREFIX+json.dumps(value['probe_failure'],separators=(',',':')).encode()+b'\n'
        assert value['stderr_bytes']==len(raw) and value['stderr_sha256']==hashlib.sha256(raw).hexdigest()


def launch_modes(flags):
    """Explicit real interactive selection; never combine it with pre-auth mode."""
    if flags==[]:return False,False
    if flags==['--capability-only']:return True,False
    if flags==['--interactive']:return False,True
    raise ValueError('Choose one explicit owner acceptance mode')


def main():
    if not __debug__:raise RuntimeError('Optimized fixture refused')
    assert len(sys.argv)>=3
    capability_only,interactive=launch_modes(sys.argv[3:])
    assert sys.platform=='linux' and os.getuid()!=0
    base=Path(sys.argv[1]).resolve(strict=True)
    public=Path(sys.argv[2]).absolute()
    if capability_only:
        # This path never opens provider input metadata or the credential file.
        public.mkdir(mode=0o700,exist_ok=False)
        image=bounded_file(base/'image.id',256).decode().strip()
        policy_path=base/'preflight-policy.json'
        inputs={'image':image,'policy_sha256':hashlib.sha256(bounded_file(policy_path,16384)).hexdigest()}
    else:
        public=public.resolve(strict=True)
        inputs=json.loads(bounded_file(base/'private-inputs.json'))
        policy_path=base/'online-policy.json'
    worker_output=base/('worker-capability' if capability_only else 'worker-acceptance')
    argv=['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
          sys.executable,str(ROOT/'harness/online_worker_fixture.py'),
          '--binary',str(base/'anv'),'--openssh','--capability-probe',str(base/'agent-ready-probe'),
          '--image',inputs['image'],'--policy',str(policy_path),'--policy-sha',inputs['policy_sha256'],
          '--owner-uid',str(os.getuid()),'--owner-gid',str(os.getgid()),
          '--output',str(worker_output)]
    if capability_only:argv+=['--capability-only']
    elif interactive:argv+=['--interactive']
    if not capability_only:argv+=['--auth-file',str(base/'limited-provider.key'),'--auth-sha',inputs['auth_sha256'],
                '--limited-account-attested']
    log=base/('root-capability-launcher-private.log' if capability_only else 'root-launcher-private.log')
    result=None
    outcome='SOURCE_FREE_CAPABILITY_PRODUCER_EXIT' if capability_only else 'INTERACTIVE_AGENT_ACCEPTANCE_PRODUCER_EXIT' if interactive else 'REAL_AGENT_ACCEPTANCE_PRODUCER_EXIT'
    with log.open('xb') as stream:
        os.fchmod(stream.fileno(),0o600)
        try:
            result=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stream,stderr=stream,timeout=15*60,close_fds=True)
        except subprocess.TimeoutExpired:
            outcome='TIMED_OUT_ROOT_OUTCOME_UNKNOWN'
        except OSError:
            outcome='LAUNCH_OR_JOIN_FAILED_ROOT_OUTCOME_UNKNOWN'
    stages=[]
    diagnostic_available=True
    try:
        for line in bounded_file(log,1<<20).decode(errors='replace').splitlines():
            if line.startswith('ANV_OWNER_FIXTURE_STAGE='):
                name=line.split('=',1)[1]
                if name in STAGES:stages.append(name)
    except (OSError,AssertionError):
        stages=[]
        diagnostic_available=False
        if result is not None:outcome='ROOT_DIAGNOSTIC_UNAVAILABLE_NO_QUALIFICATION'
    code=result.returncode if result is not None else None
    receipt={'classification':outcome,'exit_code':code,
             'stages':stages,'ordinary_owner_uid':os.getuid(),'full_product_completion':False,
             'raw_streams_private':True,'mode':'source-free-openssh-capability' if capability_only else 'real-interactive-agent-workflow' if interactive else 'real-agent-workflow',
             'diagnostic_available':diagnostic_available,
             'test_account_limit_scope':'no provider input in capability-only mode' if capability_only else 'owner provider-limit attestation'}
    (public/'owner-producer.json').write_text(json.dumps(receipt,indent=2)+'\n')
    failure=worker_output/'public-owner-command-failure.json'
    if failure.exists():
        raw=bounded_file(failure)
        value=json.loads(raw)
        verify_owner_command_failure(value)
        assert raw==(json.dumps(value,separators=(',',':'))+'\n').encode(), 'Noncanonical owner-command failure receipt refused'
        with (public/failure.name).open('xb') as stream:stream.write(raw)
        if result is not None and result.returncode==0:
            raise SystemExit('Owner-command failure forbids qualification; private fixture retained')
    if not diagnostic_available:
        raise SystemExit('Root diagnostic unavailable; private fixture retained; no qualification or cleanup authority')
    if result is None:
        raise SystemExit('Root outcome unknown; private fixture retained; no result or cleanup authority')
    for name in ['public-owner-driver.json','public-peer-stats.json','public-owner-capability.json']:
        path=worker_output/name
        if path.exists():
            raw=bounded_file(path);json.loads(raw)
            with (public/name).open('xb') as stream:stream.write(raw)
    if result.returncode!=0:
        raise SystemExit('Owner workflow refused; consult public phase and retained private fixture, not raw streams')
    joined=json.loads(bounded_file(worker_output/'public-peer-stats.json'))
    verify_openssh_join(joined,hashlib.sha256(bounded_file(base/'anv',128<<20)).hexdigest())
    if capability_only:
        from openssh_worker_fixture import validate_ready_receipt
        raw=bounded_file(worker_output/'public-owner-capability.json')
        profile_sha=hashlib.sha256(bounded_file(worker_output/'owner/remote-profile.json')).hexdigest()
        validate_ready_receipt(raw,profile_sha,inputs['image'],inputs['policy_sha256'])
        summary={'classification':'ACTUAL_OPENSSH_SOURCE_FREE_CAPABILITY_ONLY','producer_exit':0,
                 'ordinary_owner_client':True,'actual_openssh_fixture_joined':True,
                 'provider_auth_read_or_sent':False,'actual_model_executed':False,
                 'result_authority':False,'cleanup_authority':False,'full_product_completion':False}
        (public/'openssh-capability-outcomes.json').write_text(json.dumps(summary,indent=2)+'\n')
        return
    driver_dir=worker_output/'owner/acceptance'
    report_path=driver_dir/'online-agent.json'
    if not report_path.exists():report_path=driver_dir/'checkpoint.json'
    if report_path.exists():
        raw=bounded_file(report_path,1<<20)
        report=json.loads(raw)
        fields=['installed_binary_verified','environment_imported_and_original_retained',
                'signed_public_projection_prepared','real_codex_executed','developer_workflow_pass',
                'original_host_credentials_retained_and_unavailable',
                'original_signed_tests_restored_for_fresh_offline_retest','no_model_code_executed_on_host']
        if interactive:
            fields+=['interactive_codex_requested','interactive_agent_qualified']
            assert report.get('interactive_guest_exit_status_verified') is False, 'Interactive guest status must stay unverified'
        outcomes={'kind':'anv-developer-workflow-outcomes-1','producer_exit':result.returncode,
                  'full_product_completion':False}
        if interactive:
            outcomes['mode']='real-interactive-agent-workflow'
            outcomes['interactive_guest_exit_status_verified']=False
        for name in fields:
            value=report.get(name,False);assert type(value) is bool;outcomes[name]=value
        for name in ['binary_sha256','driver_sha256','image_id','source_commit']:
            value=report.get(name)
            if isinstance(value,str) and len(value)<=80 and all(c in '0123456789abcdefsha:' for c in value):outcomes[name]=value
        (public/'developer-outcomes.json').write_text(json.dumps(outcomes,indent=2)+'\n')
    assert report_path.exists() and all(outcomes[name] is True for name in fields), 'Complete actual developer outcomes required'


if __name__=='__main__':main()
