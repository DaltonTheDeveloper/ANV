"""Disposable Linux acceptance: ordinary owner CLI + existing fixed SSH peer.

Reuses harness/remotefixture, not an OpenSSH deployment/VM acceptance claim.
Explicit root fixture administration only. Failed config/state is retained.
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


def main():
    if not __debug__:raise RuntimeError('Optimized acceptance refused')
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['binary','peer','image','policy','policy-sha','auth-file','auth-sha','owner-uid','owner-gid','output']:
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--limited-account-attested',action='store_true',required=True)
    args=parser.parse_args()
    phase('inputs')
    assert sys.platform=='linux' and os.getuid()==os.geteuid()==0
    uid,gid=int(args.owner_uid),int(args.owner_gid)
    user=pwd.getpwuid(uid)
    assert uid!=0 and user.pw_gid==gid
    assert re.fullmatch('sha256:[0-9a-f]{64}',args.image)
    assert all(re.fullmatch('[0-9a-f]{64}',x) for x in [args.policy_sha,args.auth_sha])
    policy_path=Path(args.policy).resolve(strict=True)
    policy=read(policy_path,16384)
    assert hashlib.sha256(policy).hexdigest()==args.policy_sha
    value=json.loads(policy)
    assert value['kind']=='anv-direct-ip-egress-1'
    # Only stat the owner credential here. The ordinary-owner CLI performs the
    # bounded private read after its pinned worker's source-free online check.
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
    owner_env={'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),
               'USER':user.pw_name,'LOGNAME':user.pw_name,'LC_ALL':'C','PYTHONUNBUFFERED':'1'}
    root_env={'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(private),'LC_ALL':'C'}
    def owner_command(argv):
        p=subprocess.run(list(map(str,argv)),cwd=ROOT,env=owner_env,user=uid,group=gid,extra_groups=[],
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=30,close_fds=True)
        assert p.returncode==0 and not p.stderr,'Owner setup refused; retain fixture'
        return p.stdout
    key=owner/'transport.key'
    phase('owner-transport-key')
    public=owner_command([args.binary,'remote-keygen',key])
    fields=public.split();assert len(fields)==2 and fields[0]==b'ssh-ed25519'
    assert base64.b64encode(base64.b64decode(fields[1],validate=True))==fields[1]
    public_path=private/'transport.pub';create(public_path,public)
    endpoint=private/'endpoint.json';stats=private/'stats.json'
    server=None
    pending={'classification':'PENDING_REAL_AGENT_OWNER_WORKFLOW','full_product_completion':False,
             'owner_uid':uid,'worker_uid':0,'worker_fixture':str(private),'binary_sha256':binary_sha,
             'transport':'existing synthetic fixed-command SSH peer; not OpenSSH/VM qualification'}
    create(output/'pending.json',(json.dumps(pending,indent=2)+'\n').encode(),owner=(uid,gid))
    try:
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
        out=owner_command([args.binary,'remote-profile',remote,key,peer['address'],'anvfixture',peer['host_key'],
                           desc_path,hashlib.sha256(descriptor.stdout).hexdigest()])
        match=re.fullmatch(rb'remote profile digest: ([0-9a-f]{64})\n',out);assert match
        driver_out=owner/'acceptance'
        argv=[sys.executable,str(ROOT/'harness/online_agent_acceptance.py'),'--binary',str(Path(args.binary).resolve()),
              '--image',args.image,'--policy',str(policy_path),'--policy-sha',args.policy_sha,
              '--auth-file',str(auth),'--auth-sha',args.auth_sha,'--output',str(driver_out),
              '--remote-worker',str(remote),'--remote-sha',match[1].decode(),
              '--real-codex','--limited-account-attested']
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
        done=dict(pending,classification='OWNER_DRIVER_PRODUCER_ZERO',driver_exit=0,
                  provider_auth_in_root_harness=False,ordinary_owner_client=True,
                  original_streams_private=True)
        create(output/'public-owner-driver.json',(json.dumps(done,indent=2)+'\n').encode(),0o644,owner=(uid,gid))
    finally:
        if server is not None:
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
