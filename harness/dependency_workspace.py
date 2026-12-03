"""Actual synthetic native Docker offline dependency-install component.

No online agent, Podman/VM/WSL2 or full-product qualification. Owner-side only.
"""
if not __debug__:
    raise RuntimeError('optimized dependency acceptance refused')

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import selectors
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time

from reviewed_controls import split_runtime_status, verify_native_prelude

ROOT = Path(__file__).resolve().parents[1]
ENV = {'PATH':'/usr/local/bin:/usr/bin:/bin'}
LIMIT = 1 << 20
sha = lambda raw: hashlib.sha256(raw).hexdigest()
PUBLIC_FILES={'package.json','vendor/helper/package.json','vendor/helper/index.cjs',
              'main.cjs','obsolete.txt','task.cjs','network.cjs'}


def read_public_project(project):
    """Refuse unknown or unsafe objects before reading any selected bytes."""
    assert stat.S_ISDIR(project.lstat().st_mode)
    entries={p.relative_to(project).as_posix():p for p in project.rglob('*')}
    assert set(entries)==PUBLIC_FILES|{'vendor','vendor/helper'},'closed public fixture inventory'
    for name,file in entries.items():
        info=file.lstat()
        if name in PUBLIC_FILES:
            assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=LIMIT
        else:assert stat.S_ISDIR(info.st_mode)
    result={}
    for name in sorted(PUBLIC_FILES):
        file=entries[name];before=file.lstat()
        fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as stream:
            opened=os.fstat(stream.fileno())
            assert (before.st_dev,before.st_ino)==(opened.st_dev,opened.st_ino)
            assert stat.S_ISREG(opened.st_mode) and opened.st_nlink==1 and opened.st_size<=LIMIT
            raw=stream.read(LIMIT+1);after=os.fstat(stream.fileno())
            assert (opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns)
            assert len(raw)==opened.st_size
            result[name]=raw
    return result


def bounded_run(argv, env=None, timeout=210):
    """Actual dual EOF, bounded capture and total deadline; no shell or stdin."""
    selector=None;buffers={'stdout':bytearray(),'stderr':bytearray()}
    proc = subprocess.Popen(list(map(str,argv)), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=ENV if env is None else env, start_new_session=True)
    try:
        deadline=time.monotonic()+timeout
        selector=selectors.DefaultSelector()
        for stream,name in [(proc.stdout,'stdout'),(proc.stderr,'stderr')]:
            os.set_blocking(stream.fileno(),False);selector.register(stream,selectors.EVENT_READ,name)
        while selector.get_map():
            assert time.monotonic()<deadline, 'command/complete EOF deadline'
            for key,_ in selector.select(min(.1,max(0,deadline-time.monotonic()))):
                data=os.read(key.fd,8192)
                if not data:selector.unregister(key.fileobj);continue
                buffers[key.data].extend(data)
                assert sum(map(len,buffers.values()))<=LIMIT,'command output bound'
        assert time.monotonic()<deadline,'command final EOF deadline'
        status=proc.wait(timeout=deadline-time.monotonic())
        assert time.monotonic()<deadline,'command final wait deadline'
        return status,{name:bytes(raw) for name,raw in buffers.items()}
    finally:
        # One close failure must not skip the other stream or the exact owned
        # host-child join. This is fixture teardown, never container cleanup.
        original_failure=sys.exc_info()[0] is not None
        cleanup_errors=[]
        for close in ([] if selector is None else [selector.close])+[proc.stdout.close,proc.stderr.close]:
            try:close()
            except BaseException as error:cleanup_errors.append(error)
        try:
            try:
                if proc.poll() is None:proc.kill()
            finally:proc.wait(timeout=10)
        except BaseException as error:cleanup_errors.append(error)
        if cleanup_errors and not original_failure:raise cleanup_errors[0]


def write_new(path, raw, uid, gid):
    assert len(raw)<=LIMIT
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd);assert stat.S_ISREG(info.st_mode) and info.st_nlink==1
        os.fchown(fd,uid,gid);os.fchmod(fd,0o600)
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);assert n>0;view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)


def publish_report(output, report, uid, gid):
    """Durably publish owned finite evidence; any failure invalidates success."""
    root=fd=None;failure=None;root_identity=result_identity=None
    qualified=report['qualification_pass']
    report['qualification_pass']=False;report['evidence_publication_verified']=False
    def store():
        raw=(json.dumps(report,indent=2)+'\n').encode();assert len(raw)<=LIMIT
        os.lseek(fd,0,os.SEEK_SET);os.ftruncate(fd,0);view=memoryview(raw)
        while view:
            n=os.write(fd,view);assert n>0;view=view[n:]
        os.fsync(fd)
    try:
        root=os.open(output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        root_info=os.fstat(root);root_identity=(root_info.st_dev,root_info.st_ino)
        names=set(os.listdir(root))
        allowed={'image-build.log','native-primitive.log','guest-mountinfo.raw'}
        allowed.update(kind+'-'+mode+'.'+suffix for kind in ['signed','legacy']
                       for mode in ['install','missing'] for suffix in ['patch','stdout','stderr'])
        assert names<=allowed,'unexpected evidence object'
        for name in names:
            item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=root)
            try:
                info=os.fstat(item);assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=LIMIT
                os.fchown(item,uid,gid);os.fchmod(item,0o600)
            finally:os.close(item)
        fd=os.open('dependency.json',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=root)
        result_info=os.fstat(fd);result_identity=(result_info.st_dev,result_info.st_ino)
        os.fchown(fd,uid,gid);os.fchmod(fd,0o600)
        report['qualification_pass']=qualified;report['evidence_publication_verified']=True
        store();os.fsync(root)
    except BaseException as error:
        failure=error
    finally:
        if failure is not None:
            report['qualification_pass']=False;report['evidence_publication_verified']=False
            if fd is not None:
                try:store()
                except BaseException:os.write(2,b'ANV dependency evidence unpublishable; workflow failed\n')
        for owned in [fd,root]:
            if owned is not None:
                try:os.close(owned)
                except BaseException as error:
                    if failure is None:failure=error
    if failure is not None:
        report['qualification_pass']=False;report['evidence_publication_verified']=False
        # Includes a close failure after a successful write. Reopen only the
        # original directory/report inodes; never adopt a replacement object.
        reopened=None;fd=None
        try:
            assert root_identity is not None and result_identity is not None
            reopened=os.open(output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            info=os.fstat(reopened);assert (info.st_dev,info.st_ino)==root_identity
            fd=os.open('dependency.json',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=reopened)
            info=os.fstat(fd)
            assert (info.st_dev,info.st_ino)==result_identity and stat.S_ISREG(info.st_mode) and info.st_nlink==1
            store()
        except BaseException:os.write(2,b'ANV dependency evidence unpublishable; workflow failed\n')
        finally:
            for owned in [fd,reopened]:
                if owned is not None:
                    try:os.close(owned)
                    except OSError:pass
        raise failure


class Canary(socketserver.TCPServer):
    allow_reuse_address=False


class CanaryRequest(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        data=self.rfile.readline(129)
        with self.server.lock:
            if len(self.server.observations)<16:self.server.observations.append(data)
            else:self.server.overflow=True
        if data==b'ANV_SYNTHETIC_NETWORK_CANARY\n':
            self.wfile.write(b'ANV_SYNTHETIC_NETWORK_ACK\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['binary','image','config','output']:parser.add_argument(name)
    parser.add_argument('uid',type=int);parser.add_argument('gid',type=int)
    args=parser.parse_args();output=Path(args.output)
    report={'classification':'ACTUAL_NATIVE_LINUX_DOCKER_OFFLINE_LOCAL_NPM_COMPONENT_ONLY',
            'qualification_pass':False,'full_product_completion':False,
            'online_agent_qualified':False,'podman_qualified':False,'vm_wsl2_qualified':False,
            'publication_authorized':False,'cases':[],'commands':[]}
    dc=[next(str(p) for p in [Path('/usr/bin/docker'),Path('/usr/local/bin/docker')] if p.exists()),
        '--config',args.config,'--host=unix:///var/run/docker.sock']
    def run(argv,expected=0,env=None,timeout=210):
        code,streams=bounded_run(argv,env,timeout)
        report['commands'].append({'argv':list(map(str,argv)),'exit_code':code,
                                  **{name+'_sha256':sha(raw) for name,raw in streams.items()},
                                  **{name+'_bytes':len(raw) for name,raw in streams.items()}})
        assert code==expected, 'command status '+str(code)+': '+streams['stderr'][-1000:].decode(errors='replace')
        return streams
    def resources():
        return {name:sorted(run(dc+options)['stdout'].decode().splitlines()) for name,options in [
            ('containers',['ps','-aq','--no-trunc','--filter=label=org.anv.run']),
            ('volumes',['volume','ls','-q','--filter=label=org.anv.run'])]}
    try:
        assert os.geteuid()==0 and platform.system()=='Linux'
        arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine().lower()]
        assert re.fullmatch('sha256:[0-9a-f]{64}',args.image)
        git=['git','-c','safe.directory='+str(ROOT)]
        report.update(source_commit=run(git+['rev-parse','HEAD'])['stdout'].decode().strip(),
                      source_tree=run(git+['rev-parse','HEAD^{tree}'])['stdout'].decode().strip(),
                      source_checkout_clean=not run(git+['status','--porcelain'])['stdout'],
                      binary_sha256=sha(Path(args.binary).read_bytes()),
                      driver_sha256=sha(Path(__file__).read_bytes()),image_id=args.image,
                      host={'system':platform.system(),'machine':platform.machine(),'kernel':platform.release(),'uid':os.geteuid()})
        assert report['source_checkout_clean']
        report['docker_version']=json.loads(run(dc+['version','--format={{json .}}'])['stdout'])
        for side in ['Client','Server']:
            assert report['docker_version'][side]['Os']=='linux' and report['docker_version'][side]['Arch']==arch
        image=json.loads(run(dc+['image','inspect',args.image])['stdout']);assert len(image)==1
        assert image[0]['Id']==args.image and image[0]['Os']=='linux' and image[0]['Architecture']==arch
        report['image_inspect']=image[0]
        assert image[0]['Config']['Env']==['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']
        assert not image[0]['Config'].get('Volumes') and not image[0]['Config'].get('OnBuild')
        primitive=(output/'native-primitive.log').read_bytes();guest=(output/'guest-mountinfo.raw').read_bytes()
        observation=verify_native_prelude(primitive,guest)
        assert observation['native_capture_pass'] is True and observation['image']==args.image
        report.update(native_primitive_sha256=sha(primitive),source_free_mount_observation=observation)
        before=resources()
        assert b'capability/cleanup check passed' in run([args.binary,'backend-check-changes',args.image])['stdout']
        assert resources()==before
        safe_run=['run','--rm','--network=none','--read-only','--user=65534:65534','--cap-drop=ALL',
                  '--security-opt=no-new-privileges=true','--pids-limit=64','--memory=256m','--cpus=1']
        report['node_version']=run(dc+safe_run+['--entrypoint=/usr/local/bin/node',args.image,'--version'])['stdout'].decode().strip()
        report['npm_version']=run(dc+safe_run+['--entrypoint=/usr/local/bin/npm',args.image,'--version'])['stdout'].decode().strip()
        bridge=json.loads(run(dc+['network','inspect','bridge'])['stdout']);assert len(bridge)==1
        address=bridge[0]['IPAM']['Config'][0]['Gateway'];assert ipaddress.ip_address(address).version==4
        project=ROOT/'examples/dependencies/project'
        originals=read_public_project(project)
        report['public_fixture_sha256']={name:sha(raw) for name,raw in originals.items()}
        base=Path(tempfile.mkdtemp(prefix='anv-dependency-owner-'));report['synthetic_owner_directory']=str(base)
        source=base/'source';source.mkdir(mode=0o700)
        for name,raw in originals.items():
            file=source/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(raw)
        (source/'config.env').write_bytes(b'API_KEY=synthetic-project-value\n')
        keys=base/'keys';key=keys/'unlock.key';owner=base/'owner'
        run([args.binary,'vault-init',keys]);run([args.binary,'keygen',key])
        run([args.binary,'--key-file',key,'migrate',source,'config.env',owner,source/'.anv'])
        originals.update({'config.env':(source/'config.env').read_bytes(),'.anv':(source/'.anv').read_bytes()})
        def original_state():
            return {name:(file.read_bytes(),info.st_dev,info.st_ino,info.st_mode,info.st_mtime_ns,info.st_nlink)
                    for name in originals for file in [source/name] for info in [file.stat()]}
        original=original_state()
        selected=sorted(set(originals)-{'config.env'})
        with Canary((address,0),CanaryRequest) as canary:
            canary.lock=threading.Lock();canary.observations=[];canary.overflow=False
            thread=threading.Thread(target=canary.serve_forever,daemon=True);thread.start()
            try:
                port=canary.server_address[1]
                positive=safe_run.copy();positive[positive.index('--network=none')]='--network=bridge'
                positive_command=dc+positive+['--entrypoint=/usr/local/bin/node',args.image,'/dependency-network.cjs',address,str(port),'reachable']
                positive_bytes=run(positive_command)['stdout']
                assert positive_bytes==b'ANV_NETWORK_CANARY_REACHABLE\n'
                positive_count=1
                with canary.lock:assert not canary.overflow and canary.observations==[b'ANV_SYNTHETIC_NETWORK_CANARY\n']
                report['network_positive']={'same_image_id':args.image,'same_node_and_js_bytes':True,
                                            'js_sha256':sha(originals['network.cjs']),
                                            'address':address,'port':port,'reachable':True,'no_project_or_auth_values':True}
                for signed in [False,True]:
                    snapshot=base/('signed' if signed else 'legacy')
                    command=[args.binary,'--key-file',key,'project-stage',owner,source,snapshot,*selected] if signed else [args.binary,'stage',source,snapshot,*selected]
                    snapshot_digest=run(command)['stdout'].decode().strip();assert re.fullmatch('[0-9a-f]{64}',snapshot_digest)
                    plan=base/('signed-plan.json' if signed else 'legacy-plan.json')
                    command=[args.binary,'project-change-plan',owner/'owner.pub',snapshot,snapshot_digest,plan,'created.txt','obsolete.txt'] if signed else [args.binary,'change-plan',snapshot,snapshot_digest,plan,'created.txt','obsolete.txt']
                    plan_digest=run(command)['stdout'].decode().strip();assert sha(plan.read_bytes())==plan_digest
                    for mode in ['install','missing']:
                        name=('signed-' if signed else 'legacy-')+mode;state=base/(name+'-state');run([args.binary,'runtime-init',state])
                        patch=output/(name+'.patch');command=[args.binary,'--runtime-state',state,'project-work-changes' if signed else 'work-changes']
                        if signed:command+=[owner/'owner.pub']
                        command+=[snapshot,snapshot_digest,args.image,plan,plan_digest,patch,'/usr/local/bin/node','/work/task.cjs',mode,'--network-canary',address,str(port),source/'config.env',owner/'vault.bin',key]
                        saved_work=base/(name+'-work.json')
                        saved_digest=run([args.binary,'work-plan',saved_work,*command[1:]])['stdout'].decode().strip()
                        saved_raw=saved_work.read_bytes()
                        assert saved_digest==sha(saved_raw)
                        assert json.loads(saved_raw)=={'version':1,'kind':'anv-offline-reviewed-work-1','args':list(map(str,command[1:]))}
                        streams=run([args.binary,'work-run',saved_work,saved_digest],env=dict(ENV,API_KEY='synthetic-host-only',ANV_SYNTHETIC_LEAK='synthetic-host-only',NPM_TOKEN='synthetic-host-only',NODE_AUTH_TOKEN='synthetic-host-only'))
                        transaction,diagnostic=split_runtime_status(streams['stderr'],True)
                        assert diagnostic==b'' and b'ANV_NETWORK_CANARY_BLOCKED\n' in streams['stdout']
                        marker=b'ANV_OFFLINE_DEPENDENCY_INSTALL_USE_SUBPROCESS_EDIT_CREATE_DELETE_OK\n' if mode=='install' else b'ANV_OFFLINE_DEPENDENCY_CACHE_MISS_REFUSED\n'
                        assert marker in streams['stdout'] and b'agent exit status 0' in streams['stdout']
                        assert all(token not in raw for raw in streams.values() for token in [b'synthetic-project-value',b'synthetic-host-only'])
                        assert patch.is_file() and not patch.is_symlink()
                        content=patch.read_bytes();assert len(content)<=LIMIT
                        applied=base/(name+'-applied');applied.mkdir(mode=0o700)
                        for filename in selected:
                            file=applied/filename;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(originals[filename])
                        hooks=base/(name+'-hooks');hooks.mkdir(mode=0o700)
                        git_cmd=['git','-c','core.hooksPath='+str(hooks),'-C',str(applied)]
                        git_env=dict(ENV,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
                        run(git_cmd+['init','--template=','-q'],env=git_env)
                        if content:
                            run(git_cmd+['apply','--check',patch],env=git_env);run(git_cmd+['apply',patch],env=git_env)
                        actual={p.relative_to(applied).as_posix():p.read_bytes() for p in applied.rglob('*') if p.is_file() and '.git' not in p.relative_to(applied).parts}
                        expected={name:originals[name] for name in selected}
                        if mode=='install':
                            expected['main.cjs']=expected['main.cjs'].replace(b"greeting('before')",b"greeting('after')")
                            expected['created.txt']=b'offline dependency installed and exercised\n';del expected['obsolete.txt']
                        assert actual==expected and bool(content)==(mode=='install')
                        assert original_state()==original and resources()==before
                        assert thread.is_alive()
                        with canary.lock:assert not canary.overflow and canary.observations==[b'ANV_SYNTHETIC_NETWORK_CANARY\n']*positive_count
                        assert run(positive_command)['stdout']==b'ANV_NETWORK_CANARY_REACHABLE\n'
                        positive_count+=1
                        with canary.lock:assert not canary.overflow and canary.observations==[b'ANV_SYNTHETIC_NETWORK_CANARY\n']*positive_count
                        for channel,raw in streams.items():write_new(output/(name+'.'+channel),raw,args.uid,args.gid)
                        report['cases'].append({'case':name,'signed':signed,'mode':mode,'transaction':transaction,
                                                'exit_code':0,'dual_eof_verified':True,'network_canary_denied':True,
                                                'original_bytes_identity_mode_mtime_retained':True,'exact_resource_sets_restored':True,
                                                'manual_patch_exact_tree_verified':True,'patch_sha256':sha(content),
                                                'digest_bound_work_plan_used':True,'work_plan_sha256':saved_digest,
                                                'patch_bytes':len(content),'stdout_sha256':sha(streams['stdout']),'stderr_sha256':sha(streams['stderr'])})
                assert len(report['cases'])==4
            finally:
                canary.shutdown();thread.join(timeout=5);assert not thread.is_alive()
        assert resources()==before and original_state()==original
        report['qualification_pass']=True
    except BaseException as error:
        report['qualification_pass']=False;report['failure']={'type':type(error).__name__,'message':str(error)[:2000]}
        raise
    finally:
        # Publication failure fails CI independently. A partial/absent report
        # never qualifies; successful runtime work does not authorize deletion.
        publish_report(output,report,args.uid,args.gid)


if __name__=='__main__':main()
