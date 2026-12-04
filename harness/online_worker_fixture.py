"""Disposable ordinary-owner workflow with explicit synthetic or real SSH.

--openssh deploys a fresh loopback forced-command OpenSSH service. The legacy
peer remains a separately labelled protocol fixture. Neither is VM/no-share
qualification. Explicit root administration only; failed state is retained.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parent.parent


def phase(name):
    print('ANV_OWNER_FIXTURE_STAGE='+name,file=sys.stderr,flush=True)


def read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=limit
        data=bytearray()
        while len(data)<=limit:
            chunk=os.read(fd,min(65536,limit+1-len(data)))
            if not chunk:break
            data.extend(chunk)
        b=os.fstat(fd)
        assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
        assert len(data)==a.st_size
        return bytes(data)
    finally:os.close(fd)


def create(path,data,mode=0o600,owner=None):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        remaining=memoryview(data)
        while remaining:
            n=os.write(fd,remaining);assert n>0;remaining=remaining[n:]
        os.fchmod(fd,mode)
        if owner is not None:os.fchown(fd,*owner)
        os.fsync(fd)
    finally:os.close(fd)


def config_identity(path):
    value=path.lstat()
    return (value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,
            value.st_size,value.st_mtime_ns,value.st_ctime_ns,value.st_nlink)


def remove_created_config(directory,expected,identities):
    assert os.getuid()==os.geteuid()==0
    assert config_identity(directory)==identities[directory], 'Created configuration directory changed; retained'
    assert set(os.listdir(directory))=={path.name for path in expected}, 'Unexpected configuration objects; retained'
    for path,raw in expected.items():
        assert config_identity(path)==identities[path] and read(path,16384)==raw, 'Created configuration changed; retained'
    for path in expected:path.unlink()
    directory.rmdir()  # Never recursive, and only the exact newly created directory.


READY_PROBE_REFUSAL = b'agent readiness probe refused; retain worker state; no credential, agent result or cleanup authority\n'
READY_PROBE_PREFIX = b'ANV_READY_PROBE_FAILURE '
READY_PROBE_STAGES = frozenset(('arguments policy-file policy-binding profile-file profile-binding transport-file transport-domain local-context local-binding remote-error remote-error-class remote-refusal remote-nonce callback-count callback-admitted caller-context final-binding final-context result-current result-fields receipt-encoding receipt-output receipt-context receipt-binding receipt-final-context unavailable').split())
READY_CLIENT_STAGES = frozenset(('public-request profile transport-key tcp-dial handshake-deadline ssh-handshake session-deadline ssh-session stdin-pipe stdout-pipe worker-start hello-write ready-frame ready-kind ready-header ready-context ready-binding auth-callback auth-format auth-public-material auth-context auth-binding public-request-write auth-write input-close result-frame result-kind result-validation result-auth-material result-eof ssh-wait final-context final-binding ssh-extended-stderr unavailable').split())
READY_WORKER_STAGES = frozenset(('worker-entry worker-config online-policy worker-identity hello-binding state-parent pre-capability-binding state-initialization source-free-capability post-capability-binding ready-output public-request auth-intake request-binding agent-work result-output unavailable').split())
READY_GUARD_PHASES = frozenset(('preflight network-allocation host-firewall container-capture netns-firewall auth-intake agent-exec cleanup unavailable').split())
READY_GUARD_DETAILS = frozenset(('install-already-active install-native-custody install-network install-netns-open install-netns-identity auth-root-open auth-directory-open auth-directory-stamp auth-directory-filesystem auth-current-handle auth-current-stamp auth-current-name auth-mountinfo-read auth-mountinfo-policy guest-firewall-command host-firewall-command guest-firewall-schema host-firewall-schema fence-not-active fence-native-custody fence-network fence-context capability-exit capability-files capability-stdout capability-stderr unavailable').split())
READY_SSH_PREFIX_CLASSES = frozenset(('worker-record-complete worker-record-partial generic-anv sudo-lecture sudo-warning pam-session-warning session-home-warning shell-warning go-runtime-prefix go-http-log-prefix go-standard-log-prefix other').split())


def validate_ready_probe_failure(value):
    fields={'kind','stage','client_stage','callback_count','callback_admitted','caller_context',
            'result_fields_present','observation_only','result_authority','cleanup_authority','full_product_completion'}
    extra={'original_client_stage','ssh_stderr_observed'}
    if not isinstance(value,dict) or set(value) not in (fields,fields|extra,fields|extra|{'worker_failure'},fields|extra|{'ssh_stderr_prefix'},fields|extra|{'worker_failure','ssh_stderr_prefix'}):raise ValueError('Closed probe observation required')
    if value['kind']!='anv-agent-ready-probe-failure-1':raise ValueError('Probe observation domain refused')
    if not isinstance(value['stage'],str) or value['stage'] not in READY_PROBE_STAGES:raise ValueError('Probe stage refused')
    if not isinstance(value['client_stage'],str) or value['client_stage'] not in READY_CLIENT_STAGES:raise ValueError('Client stage refused')
    if 'original_client_stage' in value:
        if not isinstance(value['original_client_stage'],str) or value['original_client_stage'] not in READY_CLIENT_STAGES-{'ssh-extended-stderr'}:raise ValueError('Original client stage refused')
        if type(value['ssh_stderr_observed']) is not bool or value['ssh_stderr_observed']!=(value['client_stage']=='ssh-extended-stderr'):raise ValueError('SSH observation refused')
        if not value['ssh_stderr_observed'] and value['original_client_stage']!=value['client_stage']:raise ValueError('Client observation mismatch')
    if 'worker_failure' in value:
        facts=value['worker_failure']
        if value['ssh_stderr_observed'] is not True or not isinstance(facts,dict) or set(facts)!={'kind','stage','guard_phase','guard_detail'}:raise ValueError('Worker observation refused')
        if facts['kind']!='anv-remote-worker-failure-1':raise ValueError('Worker observation domain refused')
        for name,allowed in [('stage',READY_WORKER_STAGES),('guard_phase',READY_GUARD_PHASES),('guard_detail',READY_GUARD_DETAILS)]:
            if not isinstance(facts[name],str) or facts[name] not in allowed:raise ValueError('Worker observation code refused')
    if 'ssh_stderr_prefix' in value:
        facts=value['ssh_stderr_prefix']
        if value['ssh_stderr_observed'] is not True or not isinstance(facts,dict) or set(facts)!={'kind','class','prefix_bytes','prefix_sha256','covered_first_write'}:raise ValueError('SSH prefix observation refused')
        if facts['kind']!='anv-ssh-rejected-prefix-1' or not isinstance(facts['class'],str) or facts['class'] not in READY_SSH_PREFIX_CLASSES:raise ValueError('SSH prefix class refused')
        if type(facts['prefix_bytes']) is not int or not 1<=facts['prefix_bytes']<=512:raise ValueError('SSH prefix bound refused')
        if not isinstance(facts['prefix_sha256'],str) or re.fullmatch('[0-9a-f]{64}',facts['prefix_sha256']) is None:raise ValueError('SSH prefix digest refused')
        if type(facts['covered_first_write']) is not bool or not facts['covered_first_write'] and facts['prefix_bytes']!=512:raise ValueError('SSH prefix coverage refused')
        if (facts['class']=='worker-record-complete')!=('worker_failure' in value):raise ValueError('SSH worker-prefix observation mismatch')
    if type(value['callback_count']) is not int or not 0<=value['callback_count']<=2:raise ValueError('Probe count refused')
    for name in ['callback_admitted','result_fields_present']:
        if type(value[name]) is not bool:raise ValueError('Probe flag refused')
    if value['callback_admitted'] and value['callback_count']==0:raise ValueError('Probe callback observation refused')
    if not isinstance(value['caller_context'],str) or value['caller_context'] not in {'active','deadline','cancelled','unavailable'}:raise ValueError('Probe context refused')
    if value['observation_only'] is not True:raise ValueError('Probe observation scope refused')
    for name in ['result_authority','cleanup_authority','full_product_completion']:
        if value[name] is not False:raise ValueError('Probe authority refused')


def parse_ready_probe_failure(stderr):
    # Only the exact acceptance-probe channel is eligible. Raw stderr, duplicate
    # keys, unknown fields and extra lines stay private and diagnostically unknown.
    if not isinstance(stderr,bytes) or len(stderr)>4096:return None
    prefix=READY_PROBE_REFUSAL+READY_PROBE_PREFIX
    if not stderr.startswith(prefix) or not stderr.endswith(b'\n'):return None
    raw=stderr[len(prefix):-1]
    try:
        value=json.loads(raw)
        validate_ready_probe_failure(value)
        if json.dumps(value,separators=(',',':')).encode()!=raw:return None
    except (ValueError,TypeError,UnicodeError,RecursionError):return None
    return value


def owner_command_failure(output,uid,gid,stage,outcome,code,stdout=None,stderr=None):
    """Retain the first refused command before an independent join can fail.

    Hash only bounded captured bytes. Timeout captures are partial observations,
    not complete EOF or any result/cleanup permission. Never serialize argv,
    exception text, paths, raw streams or account/provider inputs.
    """
    bounded=isinstance(stdout,bytes) and isinstance(stderr,bytes) and len(stdout)+len(stderr)<=1<<20
    receipt={'kind':'anv-owner-command-failure-1','stage':stage,'outcome':outcome,'exit_code':code,
             'capture_within_bound':bounded,
             'stdout_bytes':len(stdout) if bounded else None,'stdout_sha256':hashlib.sha256(stdout).hexdigest() if bounded else None,
             'stderr_bytes':len(stderr) if bounded else None,'stderr_sha256':hashlib.sha256(stderr).hexdigest() if bounded else None,
             'result_authority':False,'cleanup_authority':False,'actual_model_executed':False,'full_product_completion':False}
    if stage=='owner-capability-probe' and outcome=='exit-refused' and code==1 and bounded and stdout==b'':
        facts=parse_ready_probe_failure(stderr)
        if facts is not None:receipt['probe_failure']=facts
    create(output/'public-owner-command-failure.json',(json.dumps(receipt,separators=(',',':'))+'\n').encode(),0o644,owner=(uid,gid))


def run_owner_command(argv,*,stage,output,uid,gid,environment,timeout=30):
    assert stage in {'owner-transport-key','owner-pinned-profile','owner-capability-probe'}
    try:
        p=subprocess.run(list(map(str,argv)),cwd=ROOT,env=environment,user=uid,group=gid,extra_groups=[],
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,close_fds=True)
    except subprocess.TimeoutExpired as error:
        owner_command_failure(output,uid,gid,stage,'timed-out-outcome-unknown',None,
                              b'' if error.stdout is None else error.stdout,b'' if error.stderr is None else error.stderr)
        raise
    except (OSError,subprocess.SubprocessError):
        owner_command_failure(output,uid,gid,stage,'launch-or-join-failed-unknown',None)
        raise
    if len(p.stdout)+len(p.stderr)>1<<20:
        owner_command_failure(output,uid,gid,stage,'capture-bound-exceeded',p.returncode,p.stdout,p.stderr)
    elif p.returncode!=0 or p.stderr:
        owner_command_failure(output,uid,gid,stage,'exit-refused' if p.returncode!=0 else 'stderr-refused',p.returncode,p.stdout,p.stderr)
    assert len(p.stdout)+len(p.stderr)<=1<<20,'Owner setup output bound'
    assert p.returncode==0 and not p.stderr,'Owner setup refused; retain fixture'
    return p.stdout


def owner_driver_argv(args,policy_path,auth,driver_out,remote,remote_sha):
    # The caller's capability-only branch must return before any real workflow.
    assert not args.capability_only
    return [sys.executable,str(ROOT/'harness/online_agent_acceptance.py'),'--binary',str(Path(args.binary).resolve()),
            '--image',args.image,'--policy',str(policy_path),'--policy-sha',args.policy_sha,
            '--auth-file',str(auth),'--auth-sha',args.auth_sha,'--output',str(driver_out),
            '--remote-worker',str(remote),'--remote-sha',remote_sha,
            '--real-codex-pty' if args.interactive else '--real-codex','--limited-account-attested']


def main():
    if not __debug__:raise RuntimeError('Optimized acceptance refused')
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['binary','image','policy','policy-sha','owner-uid','owner-gid','output']:
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--peer')
    parser.add_argument('--openssh',action='store_true')
    parser.add_argument('--capability-probe')
    parser.add_argument('--capability-only',action='store_true')
    parser.add_argument('--interactive',action='store_true')
    parser.add_argument('--auth-file')
    parser.add_argument('--auth-sha')
    parser.add_argument('--limited-account-attested',action='store_true')
    args=parser.parse_args()
    if args.interactive and args.capability_only:
        parser.error('Interactive work cannot be combined with capability-only mode')
    phase('inputs')
    assert sys.platform=='linux' and os.getuid()==os.geteuid()==0
    uid,gid=int(args.owner_uid),int(args.owner_gid)
    user=pwd.getpwuid(uid)
    assert uid!=0 and user.pw_gid==gid
    assert re.fullmatch('sha256:[0-9a-f]{64}',args.image)
    assert re.fullmatch('[0-9a-f]{64}',args.policy_sha)
    assert args.openssh or args.peer,'Explicit transport required'
    assert not (args.openssh and args.peer),'Choose one transport'
    assert not args.capability_only or args.capability_probe,'Source-free capability probe required'
    assert args.capability_only or (args.auth_file and args.auth_sha and args.limited_account_attested)
    policy_path=Path(args.policy).resolve(strict=True)
    policy=read(policy_path,16384)
    assert hashlib.sha256(policy).hexdigest()==args.policy_sha
    value=json.loads(policy)
    assert value['kind']=='anv-direct-ip-egress-1'
    # Only stat the owner credential here. The ordinary-owner CLI performs the
    # bounded private read after its pinned worker's source-free online check.
    auth=None
    if not args.capability_only:
        assert re.fullmatch('[0-9a-f]{64}',args.auth_sha)
        auth=Path(args.auth_file).absolute()
        assert auth==auth.resolve(strict=True), 'Credential aliases refused'
        s=auth.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_mode&0o077==0
        assert s.st_nlink==1 and 12<=s.st_size<=16384
    output=Path(args.output).absolute()
    assert not os.path.lexists(output)
    output.mkdir(mode=0o700)
    os.chown(output,uid,gid)
    owner=output/'owner'
    owner.mkdir(mode=0o700);os.chown(owner,uid,gid)
    home=owner/'home';home.mkdir(mode=0o700);os.chown(home,uid,gid)
    private=Path(tempfile.mkdtemp(prefix='anv-online-worker-',dir='/var/lib'))
    private.chmod(0o700)
    phase('administrator-config')
    candidate=private/'anv'
    raw=read(Path(args.binary).resolve(strict=True),128<<20)
    binary_sha=hashlib.sha256(raw).hexdigest();create(candidate,raw,0o555)
    peer_copy=None
    if not args.openssh:
        peer_binary=Path(args.peer).resolve(strict=True)
        peer_raw=read(peer_binary,128<<20)
        peer_copy=private/'fixed-ssh-peer';create(peer_copy,peer_raw,0o555)
    config_dir=Path('/etc/anv')
    assert not os.path.lexists(config_dir), 'Existing administrator configuration retained'
    config_dir.mkdir(mode=0o700)
    state=private/'state';state.mkdir(mode=0o700)
    worker_config={'kind':'anv-public-finite-worker-config-1','backend':'docker','image':args.image,
                   'state_parent':str(state),'podman_profile':'','online_policy_sha256':args.policy_sha}
    config=json.dumps(worker_config,separators=(',',':')).encode()
    create(config_dir/'remote-worker.json',config)
    create(config_dir/'online-policy.json',policy)
    created_config={config_dir/'remote-worker.json':config,config_dir/'online-policy.json':policy}
    config_ids={path:config_identity(path) for path in [config_dir,*created_config]}
    owner_env={'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),
               'USER':user.pw_name,'LOGNAME':user.pw_name,'LC_ALL':'C','PYTHONUNBUFFERED':'1'}
    root_env={'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(private),'LC_ALL':'C'}
    def owner_command(argv,stage,timeout=30):
        return run_owner_command(argv,stage=stage,output=output,uid=uid,gid=gid,environment=owner_env,timeout=timeout)
    key=owner/'transport.key'
    phase('owner-transport-key')
    public=owner_command([args.binary,'remote-keygen',key],'owner-transport-key')
    fields=public.split();assert len(fields)==2 and fields[0]==b'ssh-ed25519'
    assert base64.b64encode(base64.b64decode(fields[1],validate=True))==fields[1]
    public_path=private/'transport.pub';create(public_path,public)
    endpoint=private/'endpoint.json';stats=private/'stats.json'
    server=None
    openssh=None
    accepted=False
    pending={'classification':'PENDING_REAL_AGENT_OWNER_WORKFLOW','full_product_completion':False,
             'owner_uid':uid,'worker_uid':0,'worker_fixture':str(private),'binary_sha256':binary_sha,
             'transport':'actual loopback OpenSSH forced command; not VM/no-share qualification' if args.openssh else 'existing synthetic fixed-command SSH peer; not OpenSSH/VM qualification'}
    if args.interactive:pending['mode']='real-interactive-agent-workflow'
    create(output/'pending.json',(json.dumps(pending,indent=2)+'\n').encode(),owner=(uid,gid))
    try:
        if args.openssh:
            from openssh_worker_fixture import OpenSSHWorker
            phase('openssh-forced-command')
            openssh=OpenSSHWorker(private,candidate,public,binary_sha,root_env)
            peer=openssh.start()
            create(endpoint,json.dumps(peer,separators=(',',':')).encode())
        else:
            phase('fixed-ssh-peer')
            log=(private/'peer.log').open('xb')
            server=subprocess.Popen([str(peer_copy),str(candidate),str(public_path),str(endpoint),str(stats)],
                                    env=root_env,stdin=subprocess.DEVNULL,stdout=log,stderr=log,close_fds=True)
            deadline=time.monotonic()+15
            while not endpoint.exists():
                assert server.poll() is None and time.monotonic()<deadline,'Fixed SSH peer failed'
                time.sleep(0.02)
            peer=json.loads(read(endpoint,8192))
            assert peer['pid']==server.pid and peer['binary_sha256']==binary_sha
        phase('administrator-description')
        descriptor=subprocess.run([str(candidate),'remote-describe','/etc/anv/remote-worker.json'],
                                  env=root_env,stdin=subprocess.DEVNULL,capture_output=True,timeout=15,close_fds=True)
        assert descriptor.returncode==0 and not descriptor.stderr
        desc_path=owner/'worker-description.json';create(desc_path,descriptor.stdout,owner=(uid,gid))
        remote=owner/'remote-profile.json'
        phase('owner-pinned-profile')
        out=owner_command([args.binary,'remote-profile',remote,key,peer['address'],peer.get('user','anvfixture'),peer['host_key'],
                           desc_path,hashlib.sha256(descriptor.stdout).hexdigest()],'owner-pinned-profile')
        match=re.fullmatch(rb'remote profile digest: ([0-9a-f]{64})\n',out);assert match
        if args.capability_probe:
            from openssh_worker_fixture import validate_ready_receipt
            phase('owner-capability-probe')
            checked=owner_command([Path(args.capability_probe).resolve(strict=True),
                                   '--profile',remote,'--profile-sha',match[1].decode(),'--image',args.image,
                                   '--policy',policy_path,'--policy-sha',args.policy_sha],'owner-capability-probe',timeout=180)
            validate_ready_receipt(checked,match[1].decode(),args.image,args.policy_sha)
            create(output/'public-owner-capability.json',checked,0o644,owner=(uid,gid))
        if args.capability_only:
            create(output/'public-owner-driver.json',(json.dumps(dict(pending,
                   classification='SOURCE_FREE_OWNER_CAPABILITY_ONLY',provider_auth_in_root_harness=False,
                   provider_auth_read_or_sent=False,actual_model_executed=False,ordinary_owner_client=True),indent=2)+'\n').encode(),0o644,owner=(uid,gid))
            accepted=True
            return
        driver_out=owner/'acceptance'
        argv=owner_driver_argv(args,policy_path,auth,driver_out,remote,match[1].decode())
        phase('owner-real-agent-workflow')
        # Model/guest streams remain private. This root harness never executes
        # returned application code; the driver requests a fresh guarded retest.
        with (owner/'driver-private.log').open('xb') as stream:
            os.fchown(stream.fileno(),uid,gid);os.fchmod(stream.fileno(),0o600)
            p=subprocess.run(argv,cwd=ROOT,env=owner_env,user=uid,group=gid,extra_groups=[],
                             stdin=subprocess.DEVNULL,stdout=stream,stderr=stream,timeout=12*60,close_fds=True)
        create(output/'driver-exit.txt',(str(p.returncode)+'\n').encode(),owner=(uid,gid))
        assert p.returncode==0,'Real owner workflow refused; private logs/state retained'
        # Full report is still private pending review. This small public receipt
        # cannot manufacture actual-agent success independently of that driver.
        done=dict(pending,classification='OWNER_INTERACTIVE_DRIVER_PRODUCER_ZERO' if args.interactive else 'OWNER_DRIVER_PRODUCER_ZERO',driver_exit=0,
                  provider_auth_in_root_harness=False,ordinary_owner_client=True,
                  original_streams_private=True)
        create(output/'public-owner-driver.json',(json.dumps(done,indent=2)+'\n').encode(),0o644,owner=(uid,gid))
        accepted=True
    finally:
        if openssh is not None:
            phase('owned-openssh-join')
            try:
                final=openssh.close()
                if accepted:
                    openssh.close_stage='worker-config-retirement'
                    remove_created_config(config_dir,created_config,config_ids)
                    final['created_worker_config_removed']=True
                openssh.close_stage='transport-receipt-publication'
                create(output/'public-peer-stats.json',json.dumps(final,indent=2).encode()+b'\n',0o644,owner=(uid,gid))
            except BaseException:
                # Closed, read-only metadata only. Preserve the original failed
                # producer; this receipt grants no result or cleanup authority.
                failed=openssh.join_failure_receipt()
                create(output/'public-peer-stats.json',json.dumps(failed,indent=2).encode()+b'\n',0o644,owner=(uid,gid))
                raise
        elif server is not None:
            phase('owned-peer-join')
            if server.poll() is None:server.send_signal(signal.SIGTERM)
            server.wait(timeout=30)  # Join the exact existing peer and its workers.
            assert server.returncode==0,'SSH peer did not join cleanly; fixture retained'
            final=json.loads(read(stats,65536))
            assert final['active']==0 and final['binary_sha256']==binary_sha
            create(output/'public-peer-stats.json',json.dumps(final,indent=2).encode()+b'\n',0o644,owner=(uid,gid))
    phase('complete')


if __name__=='__main__':
    main()
