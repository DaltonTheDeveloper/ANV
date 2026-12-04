"""Run explicit real-agent acceptance, publishing only fixed public metadata."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent.parent
STAGES={'inputs','administrator-config','owner-transport-key','fixed-ssh-peer',
        'administrator-description','owner-pinned-profile','owner-real-agent-workflow','owned-peer-join','complete'}


def main():
    if not __debug__:raise RuntimeError('Optimized fixture refused')
    assert len(sys.argv)==3 and os.getuid()!=0
    base=Path(sys.argv[1]).resolve(strict=True)
    public=Path(sys.argv[2]).resolve(strict=True)
    inputs=json.loads((base/'private-inputs.json').read_bytes())
    argv=['sudo','-n','/usr/bin/env','-i','PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
          sys.executable,str(ROOT/'harness/online_worker_fixture.py'),
          '--binary',str(base/'anv'),'--peer',str(base/'ssh-peer'),'--image',inputs['image'],
          '--policy',str(base/'online-policy.json'),'--policy-sha',inputs['policy_sha256'],
          '--auth-file',str(base/'limited-provider.key'),'--auth-sha',inputs['auth_sha256'],
          '--owner-uid',str(os.getuid()),'--owner-gid',str(os.getgid()),
          '--output',str(base/'worker-acceptance'),'--limited-account-attested']
    log=base/'root-launcher-private.log'
    result=None
    outcome='REAL_AGENT_ACCEPTANCE_PRODUCER_EXIT'
    with log.open('xb') as stream:
        os.fchmod(stream.fileno(),0o600)
        try:
            result=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stream,stderr=stream,timeout=15*60,close_fds=True)
        except subprocess.TimeoutExpired:
            outcome='TIMED_OUT_ROOT_OUTCOME_UNKNOWN'
        except OSError:
            outcome='LAUNCH_OR_JOIN_FAILED_ROOT_OUTCOME_UNKNOWN'
    stages=[]
    for line in log.read_text(errors='replace').splitlines():
        if line.startswith('ANV_OWNER_FIXTURE_STAGE='):
            name=line.split('=',1)[1]
            if name in STAGES:stages.append(name)
    code=result.returncode if result is not None else None
    receipt={'classification':outcome,'exit_code':code,
             'stages':stages,'ordinary_owner_uid':os.getuid(),'full_product_completion':False,
             'raw_streams_private':True,'test_account_limit_scope':'owner provider-limit attestation'}
    (public/'owner-producer.json').write_text(json.dumps(receipt,indent=2)+'\n')
    if result is None:
        raise SystemExit('Root outcome unknown; private fixture retained; no result or cleanup authority')
    driver_dir=base/'worker-acceptance/owner/acceptance'
    report_path=driver_dir/'online-agent.json'
    if not report_path.exists():report_path=driver_dir/'checkpoint.json'
    if report_path.exists():
        raw=report_path.read_bytes();assert len(raw)<=1<<20
        report=json.loads(raw)
        fields=['installed_binary_verified','environment_imported_and_original_retained',
                'signed_public_projection_prepared','real_codex_executed','developer_workflow_pass',
                'original_host_credentials_retained_and_unavailable',
                'original_signed_tests_restored_for_fresh_offline_retest','no_model_code_executed_on_host']
        outcomes={'kind':'anv-developer-workflow-outcomes-1','producer_exit':result.returncode,
                  'full_product_completion':False}
        for name in fields:
            value=report.get(name,False);assert type(value) is bool;outcomes[name]=value
        for name in ['binary_sha256','driver_sha256','image_id','source_commit']:
            value=report.get(name)
            if isinstance(value,str) and len(value)<=80 and all(c in '0123456789abcdefsha:' for c in value):outcomes[name]=value
        (public/'developer-outcomes.json').write_text(json.dumps(outcomes,indent=2)+'\n')
    for name in ['public-owner-driver.json','public-peer-stats.json']:
        path=base/'worker-acceptance'/name
        if path.exists():
            raw=path.read_bytes();assert len(raw)<=65536;json.loads(raw)
            with (public/name).open('xb') as stream:stream.write(raw)
    if result.returncode!=0:
        raise SystemExit('Real owner workflow refused; consult public phase and retained private fixture, not raw model streams')


if __name__=='__main__':main()
