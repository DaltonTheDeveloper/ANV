"""Run fresh approved npm install/test controls through the existing ANV guard.

No model/provider account, package execution on the host, image pull or fallback.
Use the same immutable --node-cache image supplied to the coding agent.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys

from online_acceptance_platform import bounded_native_run, reject_parent_aliases
from reviewed_controls import split_runtime_status

ROOT=Path(__file__).resolve().parents[1]
ENV={'PATH':'/usr/local/bin:/usr/bin:/bin'}
FILES={'package.json','package-lock.json','main.cjs','test.cjs','cache-miss.cjs'}
LIMIT=1<<20


def require(value):
    if not value:raise ValueError('Approved npm acceptance predicate refused')


def read_file(path,limit=LIMIT):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 0<=first.st_size<=limit)
        data=bytearray()
        while len(data)<=limit:
            part=os.read(fd,min(65536,limit+1-len(data)))
            if not part:break
            data.extend(part)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        require(identity(first)==identity(os.fstat(fd)) and len(data)==first.st_size)
        return bytes(data),identity(first)
    finally:os.close(fd)


def hook_patch():
    return b''.join((f'diff --git a/{name} b/{name}\nnew file mode 100644\n--- /dev/null\n+++ b/{name}\n@@ -0,0 +1,1 @@\n+{content}\n').encode()
                    for name,content in [('install-hook-ran.txt','synthetic guarded install hook ran'),
                                         ('pretest-hook-ran.txt','synthetic guarded pretest hook ran')])


def change_plan_arguments(owner_public,snapshot,snapshot_sha,plan):
    # The CLI has separate CREATE_CSV and DELETE_CSV operands.
    return ['project-change-plan',owner_public,snapshot,snapshot_sha,plan,
            'install-hook-ran.txt,pretest-hook-ran.txt','-']


def validate_case(name,streams,patch,local):
    require(name in {'default-install-test','explicit-scripts','empty-cache'})
    transaction,diagnostic=split_runtime_status(streams['stderr'],local)
    footer=b'reviewed patch exported (agent exit status 0; text-100644 convention; original modes unverified)\n'
    lines=[line+b'\n' for line in streams['stdout'].split(b'\n')[:-1]]
    require(diagnostic==b'' and streams['stdout'].endswith(b'\n') and bool(lines) and lines[-1]==footer and streams['stdout'].count(b'reviewed patch exported (')==1)
    application=b'ANV_LOCKED_NODE_APPLICATION_TEST_PASS\n'
    helper=b'ANV_APPROVED_OFFLINE_NPM_INSTALL_AND_TEST_PASS\n'
    miss=b'ANV_LOCKED_NODE_EMPTY_CACHE_ENOTCACHED_PASS\n'
    expected={miss} if name=='empty-cache' else {application,helper}
    for marker in {application,helper,miss}:
        require(lines.count(marker)==(1 if marker in expected else 0))
        require(streams['stdout'].count(marker)==(1 if marker in expected else 0))
    if name=='empty-cache':
        require(patch==b'')
    else:
        require(patch==(hook_patch() if name=='explicit-scripts' else b''))
    for raw in streams.values():
        require(b'anv-npm-synthetic-project-value' not in raw and b'anv-npm-synthetic-host-value' not in raw)
    return transaction


def main():
    if not __debug__:raise ValueError('Optimized npm acceptance refused')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',required=True)
    parser.add_argument('--binary-sha',required=True)
    parser.add_argument('--image',required=True)
    parser.add_argument('--output',required=True)
    backend=parser.add_mutually_exclusive_group(required=True)
    backend.add_argument('--runtime-state')
    backend.add_argument('--remote-worker')
    parser.add_argument('--remote-sha')
    args=parser.parse_args()
    require(sys.platform=='linux' and platform.machine() in {'x86_64','aarch64'})
    require(bool(re.fullmatch('sha256:[0-9a-f]{64}',args.image)) and bool(re.fullmatch('[0-9a-f]{64}',args.binary_sha)))
    require(bool(args.remote_worker)==bool(args.remote_sha))
    if args.remote_sha:require(bool(re.fullmatch('[0-9a-f]{64}',args.remote_sha)))
    if args.runtime_state:require(os.geteuid()==0)
    binary=Path(args.binary).absolute();reject_parent_aliases(binary.parent)
    binary_raw,binary_id=read_file(binary,128<<20)
    require(hashlib.sha256(binary_raw).hexdigest()==args.binary_sha)
    output=Path(args.output).absolute();reject_parent_aliases(output.parent)
    if os.geteuid()==0:
        for path in [output.parent,*output.parent.parents]:
            info=path.lstat();require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022)
    output.mkdir(mode=0o755)
    output.chmod(0o755)
    private=output/'private';private.mkdir(mode=0o700)
    report={'kind':'anv-approved-npm-guarded-acceptance-1','classification':'INCOMPLETE_NO_QUALIFICATION',
            'architecture':{'x86_64':'amd64','aarch64':'arm64'}[platform.machine()],
            'execution_backend':'local-rootful-docker' if args.runtime_state else 'pinned-remote-worker',
            'worker_architecture_from_local_host_only':bool(args.runtime_state),
            'binary_sha256':args.binary_sha,'image':args.image,'cases':[],
            'provider_auth_supplied':False,'real_model_executed':False,'full_product_completion':False,
            'vm_or_no_share_qualification':False,'general_recovery_authority':False,
            'host_executed_project_or_dependency_code':False,'runtime_image_pull':False,'qualification_pass':False}
    def run(argv,name,env=None):
        report['phase']=name
        raw,identity=read_file(binary,128<<20)
        require(identity==binary_id and hashlib.sha256(raw).hexdigest()==args.binary_sha)
        status,streams=bounded_native_run([binary,*argv],env or ENV,timeout=210,limit=LIMIT)
        report['last_host_command']={'stage':name,'exit_code':status,
            **{stream+'_bytes':len(data) for stream,data in streams.items()},
            **{stream+'_sha256':hashlib.sha256(data).hexdigest() for stream,data in streams.items()}}
        for stream,data in streams.items():
            with (private/(name+'.'+stream)).open('xb') as file:os.fchmod(file.fileno(),0o600);file.write(data)
        require(status==0)
        return streams
    try:
        source=private/'source';source.mkdir(mode=0o700)
        sample=ROOT/'examples/online-agent/project-node'
        require({p.name for p in sample.iterdir()}==FILES)
        for name in sorted(FILES):
            raw,_=read_file(sample/name)
            (source/name).write_bytes(raw)
        (source/'config.env').write_bytes(b'ANV_PROJECT_TOKEN=anv-npm-synthetic-project-value\n')
        keys=private/'keys';key=keys/'unlock.key';owner=private/'owner'
        run(['vault-init',keys],'vault-init');run(['keygen',key],'keygen')
        run(['--key-file',key,'migrate',source,'config.env',owner,source/'.anv'],'migrate')
        boundary={'kind':'anv-synthetic-npm-boundaries-1','host_paths':[str(source/'config.env'),str(owner/'vault.bin'),str(key)]}
        (source/'npm-boundaries.json').write_text(json.dumps(boundary,separators=(',',':'))+'\n')
        selected=sorted(FILES|{'.anv','npm-boundaries.json'})
        originals={name:read_file(source/name) for name in selected+['config.env']}
        snapshot=private/'snapshot'
        snapshot_sha=run(['--key-file',key,'project-stage',owner,source,snapshot,*selected],'stage')['stdout'].decode().strip()
        require(bool(re.fullmatch('[0-9a-f]{64}',snapshot_sha)))
        plan=private/'changes.json'
        plan_sha=run(change_plan_arguments(owner/'owner.pub',snapshot,snapshot_sha,plan),'plan')['stdout'].decode().strip()
        require(hashlib.sha256(read_file(plan)[0]).hexdigest()==plan_sha)
        if args.runtime_state:
            state=Path(args.runtime_state).absolute();reject_parent_aliases(state.parent)
            run(['runtime-init',state],'runtime-init')
            prefix=['--runtime-state',state]
        else:prefix=['--remote-worker',args.remote_worker,args.remote_sha]
        for name,program in [('default-install-test',['/usr/local/bin/anv-npm-ci','--test']),
                             ('explicit-scripts',['/usr/local/bin/anv-npm-ci','--allow-scripts','--test']),
                             ('empty-cache',['/usr/local/bin/node','/work/cache-miss.cjs'])]:
            patch=private/(name+'.patch')
            env=dict(ENV,ANV_HOST_CANARY='anv-npm-synthetic-host-value',NPM_TOKEN='anv-npm-synthetic-host-value',NODE_AUTH_TOKEN='anv-npm-synthetic-host-value')
            streams=run([*prefix,'project-work-changes',owner/'owner.pub',snapshot,snapshot_sha,args.image,
                         plan,plan_sha,patch,*program],name,env)
            patch_raw,_=read_file(patch)
            transaction=validate_case(name,streams,patch_raw,bool(args.runtime_state))
            require(all(read_file(source/file)==original for file,original in originals.items()))
            report['cases'].append({'case':name,'guarded_cli_exit':0,'dual_eof_and_wait':True,
                'transaction':transaction,'patch_bytes':len(patch_raw),'patch_sha256':hashlib.sha256(patch_raw).hexdigest(),
                'stdout_sha256':hashlib.sha256(streams['stdout']).hexdigest(),'stderr_sha256':hashlib.sha256(streams['stderr']).hexdigest(),
                'synthetic_originals_retained':True,'guarded_result_after_cleanup':True})
        report.update(classification='APPROVED_PUBLIC_NPM_INSTALL_TEST_AND_MISS_PASSED',phase='complete',qualification_pass=True)
    finally:
        with (output/'public-npm-acceptance.json').open('xb') as stream:
            os.fchmod(stream.fileno(),0o644)
            stream.write((json.dumps(report,indent=2)+'\n').encode())


if __name__=='__main__':main()
