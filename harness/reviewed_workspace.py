"""Actual root-run native Docker reviewed-change component acceptance.

Synthetic data only. Does not qualify VM/WSL2/Podman/online/full product gates.
"""
import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import signal
import stat
import struct
import subprocess
import tempfile
import termios
import time
import traceback
from reviewed_controls import CASES, split_runtime_status, verify_native_prelude, publish_evidence

if not __debug__:
    raise RuntimeError('Optimized Python cannot run acceptance')
ROOT=Path(__file__).resolve().parent.parent
p=argparse.ArgumentParser(description=__doc__)
for name in ['binary','probe','image','config','output']:
    p.add_argument(name)
p.add_argument('owner_uid',type=int);p.add_argument('owner_gid',type=int)
a=p.parse_args()
out=Path(a.output);out.mkdir(mode=0o700,exist_ok=True)
env={'PATH':'/usr/local/bin:/usr/bin:/bin'}
docker=next(str(x) for x in [Path('/usr/bin/docker'),Path('/usr/local/bin/docker')] if x.exists())
dc=[docker,'--config',a.config,'--host=unix:///var/run/docker.sock']
sha=lambda b:hashlib.sha256(b).hexdigest()
git=['git','-c','safe.directory='+str(ROOT)]
report={'classification':'ACTUAL_NATIVE_LINUX_DOCKER_REVIEWED_TEXT_COMPONENT_ONLY',
        'qualification_pass':False,'full_product_completion':False,'online_agent_qualified':False,
        'generic_agent_qualified':False,'experimental_native_docker_commands_callable':True,
        'release_qualified':False,'podman_workflow_admitted':False,
        'source_commit':subprocess.check_output(git+['rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        'source_tree':subprocess.check_output(git+['rev-parse','HEAD^{tree}'],cwd=ROOT,text=True).strip(),
        'source_checkout_clean':not subprocess.check_output(git+['status','--porcelain'],cwd=ROOT),
        'driver_sha256':sha(Path(__file__).read_bytes()),'binary_sha256':sha(Path(a.binary).read_bytes()),
        'host':{'system':platform.system(),'machine':platform.machine(),'kernel':platform.release(),'uid':os.geteuid()},
        'image_id':a.image,'cases':[]}

def run(argv,data=None,expected=0,timeout=210):
    result=subprocess.run(list(map(str,argv)),input=data,capture_output=True,env=env,timeout=timeout)
    assert len(result.stdout)+len(result.stderr)<=1<<20,'synthetic command output bound'
    assert result.returncode==expected,(list(map(str,argv)),result.returncode,result.stdout[-1200:],result.stderr[-2400:])
    return result.stdout

def resources():
    return {kind:sorted(run(dc+args).decode().splitlines()) for kind,args in [
        ('containers',['ps','-aq','--no-trunc','--filter=label=org.anv.run']),
        ('volumes',['volume','ls','-q','--filter=label=org.anv.run'])]}

def new_process(argv,terminal=False):
    slave=master=None;original=None
    if terminal:
        master,slave=os.openpty();fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0));original=termios.tcgetattr(slave)
        def setup():
            os.setsid();fcntl.ioctl(0,termios.TIOCSCTTY,0)
        proc=subprocess.Popen(argv,stdin=slave,stdout=slave,stderr=subprocess.PIPE,preexec_fn=setup,env=dict(env,API_KEY='synthetic-host-only',ANV_SYNTHETIC_LEAK='synthetic-host-only'))
        streams=[(master,'stdout'),(proc.stderr,'stderr')]
    else:
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=dict(env,API_KEY='synthetic-host-only',ANV_SYNTHETIC_LEAK='synthetic-host-only'))
        streams=[(proc.stdout,'stdout'),(proc.stderr,'stderr')]
    terminal_state={'slave':slave,'restored_before_close':None,'transcript_complete':False}
    selector=selectors.DefaultSelector();buffers={'stdout':bytearray(),'stderr':bytearray()}
    for stream,label in streams:selector.register(stream,selectors.EVENT_READ,label)
    def pump(seconds=.05):
        for key,_ in selector.select(seconds):
            fd=key.fd
            try:data=os.read(fd,8192)
            except OSError as e:
                if e.errno!=errno.EIO or fd!=master:raise
                data=b''
            if not data:selector.unregister(key.fileobj);continue
            buffers[key.data].extend(data)
            assert sum(map(len,buffers.values()))<=1<<20,'session output bound'
    def drain_after_exit():
        assert proc.poll() is not None
        if terminal_state['slave'] is not None:
            # Inspect restoration before closing the parent's last slave. Its
            # deliberate lifetime otherwise prevents an honest master EOF.
            terminal_state['restored_before_close']=termios.tcgetattr(terminal_state['slave'])==original
            os.close(terminal_state['slave']);terminal_state['slave']=None
        end=time.monotonic()+10
        while selector.get_map():
            assert time.monotonic()<end,'post-exit transcript did not reach EOF'
            pump(.05)
        terminal_state['transcript_complete']=True
    def wait_for(predicate,seconds):
        end=time.monotonic()+seconds
        while not predicate():
            assert time.monotonic()<end,'session deadline'
            if proc.poll() is not None:drain_after_exit();assert predicate(),repr(bytes(buffers['stderr']));break
            pump()
    def finish():
        wait_for(lambda:proc.poll() is not None,210)
        drain_after_exit()
        return proc.returncode,{k:bytes(v) for k,v in buffers.items()}
    def close():
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:proc.wait(timeout=25)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
        selector.close()
        for stream in [proc.stdin,proc.stdout,proc.stderr]:
            if stream is not None:stream.close()
        if terminal_state['slave'] is not None:os.close(terminal_state['slave']);terminal_state['slave']=None
        if master is not None:os.close(master)
    return proc,buffers,pump,wait_for,finish,close,master,terminal_state,original

def tree(path):
    return {p.relative_to(path).as_posix():p.read_bytes() for p in path.rglob('*') if p.is_file() and '.git' not in p.relative_to(path).parts}

def freeze_control(before,session):
    active=set(resources()['containers'])-set(before['containers']);assert len(active)==1
    cid=active.pop();assert re.fullmatch('[0-9a-f]{64}',cid)
    item=json.loads(run(dc+['inspect',cid]))[0]
    assert item['State']['Running'] and not item['State']['Paused']
    mount=next(m for m in item['Mounts'] if m['Destination']=='/work')
    counter=Path(mount['Source'])/'.anv-tmp/counter'
    def sample_different():
        values=[];end=time.monotonic()+5
        while len(set(values))<2:
            assert time.monotonic()<end,'writer positive never changed'
            try:
                value=counter.read_bytes()
                assert re.fullmatch(b'[0-9]+',value),'invalid writer counter'
                values.append(value)
            except FileNotFoundError:pass
            session[2](.02)
        return values
    moving=sample_different()
    run(dc+['pause',cid]);frozen=json.loads(run(dc+['inspect',cid]))[0];assert frozen['State']['Paused']
    cg=Path('/proc')/str(item['State']['Pid'])/'cgroup';raw=cg.read_text();path=raw.removeprefix('0::').strip()
    assert raw.startswith('0::/') and (path=='/docker/'+cid or path=='/system.slice/docker-'+cid+'.scope')
    group=Path('/sys/fs/cgroup'+path)
    assert group.joinpath('cgroup.freeze').read_text().strip()=='1'
    events=dict(line.split() for line in group.joinpath('cgroup.events').read_text().splitlines())
    assert events['frozen']=='1' and events['populated']=='1'
    stable=[]
    for _ in range(3):stable.append(counter.read_bytes());session[2](.02)
    assert len(set(stable))==1
    run(dc+['unpause',cid]);resumed=sample_different()
    return {'exact_cid':cid,'moving_values':[v.decode() for v in moving],
            'paused_values':[v.decode() for v in stable],'resumed_values':[v.decode() for v in resumed],
            'effective_freeze_events':events,'scope':'separate same-CID live writer mechanism control before tool completion; final collection has its own original native gates'}

try:
    assert os.geteuid()==0 and platform.system()=='Linux'
    assert report['source_checkout_clean'],'qualification requires a clean source checkout'
    primitive=(out/'native-primitive.log').read_bytes()
    observation=verify_native_prelude(primitive,(out/'guest-mountinfo.raw').read_bytes())
    assert observation['image']==a.image,'source-free observer used a different image'
    report['source_free_mount_observation_verified']=True
    report['source_free_mount_capture_pass']=observation['native_capture_pass']
    report['source_free_propagation_mechanism_controls_verified']=observation['native_capture_pass']
    report['source_free_mount_observation']=observation
    assert observation['native_capture_pass'] is True,'diagnostic-only source-free capture cannot qualify the native workflow'
    report['native_root_primitive_controls_verified']=True
    report['native_primitive_log_sha256']=sha(primitive)
    arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine().lower()]
    assert re.fullmatch('sha256:[0-9a-f]{64}',a.image)
    report['docker_version']=json.loads(run(dc+['version','--format={{json .}}']))
    for side in ['Client','Server']:
        assert report['docker_version'][side]['Os']=='linux' and report['docker_version'][side]['Arch']==arch
    baseline_resources=resources()
    capability=run([a.binary,'backend-check-changes',a.image])
    assert b'capability/cleanup check passed' in capability and resources()==baseline_resources
    report['synthetic_capability_and_cleanup_check_passed']=True
    with tempfile.TemporaryDirectory(prefix='anv-reviewed-case-') as temporary:
        base=Path(temporary);source=base/'source';source.mkdir(mode=0o700)
        originals={'go.mod':b'module greeting\n\ngo 1.26\n',
                   'greeting.go':b'package greeting\n\nfunc Greeting() string { return "before" }\n',
                   'greeting_test.go':b'package greeting\nimport "testing"\nfunc TestGreeting(t *testing.T){if Greeting()!="after"{t.Fatal("needs edit")}}\n',
                   'obsolete.txt':b'old\n','empty-old.txt':b'',
                   'config.env':b'API_KEY=synthetic-project-value\n'}
        for name,data in originals.items():(source/name).write_bytes(data)
        keydir=base/'keys';key=keydir/'unlock.key';owner=base/'owner'
        run([a.binary,'vault-init',keydir]);run([a.binary,'keygen',key])
        run([a.binary,'--key-file',key,'migrate',source,'config.env',owner,source/'.anv'])
        originals['.anv']=(source/'.anv').read_bytes()
        def original_metadata():
            return {n:(s.st_dev,s.st_ino,s.st_mode,s.st_mtime_ns,s.st_uid,s.st_gid,s.st_nlink)
                    for n in originals for s in [(source/n).stat()]}
        retained_metadata=original_metadata()
        selectors_=['.anv','go.mod','greeting.go','greeting_test.go','obsolete.txt','empty-old.txt']
        snapshots={};plans={}
        for kind in ['legacy','signed','all']:
            snapshot=base/('snapshot-'+kind)
            selected=[x for x in selectors_ if kind!='all' or x!='.anv']
            cmd=[a.binary,'--key-file',key,'project-stage',owner,source,snapshot,*selected] if kind=='signed' else [a.binary,'stage',source,snapshot,*selected]
            digest=run(cmd).decode().strip();assert re.fullmatch('[0-9a-f]{64}',digest)
            snapshots[kind]=(snapshot,digest,selected)
            plan=base/('plan-'+kind+'.json')
            create='-' if kind=='all' else 'created_test.go,nested/note.txt,new-empty.txt'
            remove=','.join(selected) if kind=='all' else 'obsolete.txt,empty-old.txt'
            cmd=[a.binary,'project-change-plan',owner/'owner.pub',snapshot,digest,plan,create,remove] if kind=='signed' else [a.binary,'change-plan',snapshot,digest,plan,create,remove]
            plan_digest=run(cmd).decode().strip();assert sha(plan.read_bytes())==plan_digest
            plans[kind]=(plan,plan_digest)
        state=base/'runtime';run([a.binary,'runtime-init',state])
        with (base/'anv-supervisor-marker-control').open('w+b') as marker:
            marker.write(b'synthetic-control\n');marker.flush()
            negative=subprocess.run([a.probe,'reviewed-fd-control'],capture_output=True,env=env,timeout=10)
            assert negative.returncode==40 and b'ANV_REVIEWED_FD_POSITIVE' not in negative.stdout
            control=subprocess.run([a.probe,'reviewed-fd-control'],pass_fds=(marker.fileno(),),capture_output=True,env=env,timeout=10)
            assert control.returncode==0 and b'ANV_REVIEWED_FD_POSITIVE' in control.stdout
            report['same_probe_host_only_inherited_handle_positive_and_negative']=True
        for name,mode,kind in CASES:
            snapshot,digest,selected=snapshots[kind];plan,plan_digest=plans[kind]
            patch=out/(name+'.patch');before=resources();terminal=mode.startswith('pty-')
            cmd=[a.binary]
            if kind=='signed':cmd+=['--runtime-state',str(state)]
            command='project-work-changes' if kind=='signed' else 'work-changes'
            if terminal:command+='-pty'
            cmd += [command]
            if kind=='signed':cmd += [str(owner/'owner.pub')]
            cmd += [str(snapshot),digest,a.image,str(plan),plan_digest,str(patch),'/probe','reviewed-change',mode,str(source/'config.env'),str(owner/'vault.bin'),str(key)]
            session=new_process(cmd,terminal);proc,buffers,pump,wait_for,finish,close,master,terminal_state,original=session
            row={'case':name,'mode':mode,'projected':kind=='signed','terminal':terminal}
            try:
                interactive=terminal or mode in ['full-bg','cancel']
                if interactive:
                    wait_for(lambda:b'ANV_REVIEWED_READY' in buffers['stdout'],40)
                    assert proc.poll() is None
                    if terminal:assert termios.tcgetattr(terminal_state['slave'])!=original,'raw terminal positive missing'
                    if mode=='full-bg':row['writer_freeze_control']=freeze_control(before,session)
                    if mode in ['cancel','pty-cancel']:proc.send_signal(signal.SIGTERM)
                    elif terminal:os.write(master,b'finish\n')
                    else:proc.stdin.write(b'finish\n');proc.stdin.flush()
                else:proc.stdin.close();proc.stdin=None
                code,data=finish()
                if terminal:assert terminal_state['restored_before_close'],'original termios not restored before fixture repair'
                stdout,stderr=data['stdout'],data['stderr']
                transaction,diagnostic=split_runtime_status(stderr,kind=='signed')
                if transaction:
                    row['runtime_transaction']=transaction
                    intent=json.loads((state/(transaction+'.intent.json')).read_bytes())
                    assert intent['transaction']==transaction and intent['image']==a.image
                    cid=(state/(transaction+'.container')).read_text()
                    assert re.fullmatch('[0-9a-f]{64}',cid),'missing original journal container'
                    row['original_journal_container']=cid
                    if 'writer_freeze_control' in row:assert row['writer_freeze_control']['exact_cid']==cid
                assert terminal_state['transcript_complete']
                assert b'ANV_REVIEWED_CONFINEMENT_OK' in stdout and ('ANV_REVIEWED_MODE='+mode).encode() in stdout
                assert ('ANV_REVIEWED_ARCH='+arch).encode() in stdout
                positive=mode in ['full','full-bg','pty-full','all-deleted','noop','stream-failure']
                if positive:
                    assert code==(1 if mode=='stream-failure' else 0) and patch.is_file(),stderr
                    assert b'ANV_REVIEWED_DONE' in stdout
                    if mode in ['full','full-bg','pty-full','stream-failure']:assert b'ANV_REVIEWED_CREATED_TEST' in stdout and b'PASS' in stdout
                    if terminal:assert b'ANV_REVIEWED_TTY_SUBPROCESS' in stdout and b'guest exit status unverified' in stdout
                    applied=base/('applied-'+name);applied.mkdir(mode=0o700)
                    for filename in selected:(applied/filename).write_bytes(originals[filename])
                    content=patch.read_bytes()
                    hooks=base/('hooks-'+name);hooks.mkdir(mode=0o700)
                    git_cmd=['git','-c','core.hooksPath='+str(hooks),'-C',str(applied)]
                    git_env=dict(env,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
                    for suffix in [['init','--template=','-q']]+([] if not content else [['apply','--check',str(patch)],['apply',str(patch)]]):
                        result=subprocess.run(git_cmd+suffix,capture_output=True,env=git_env,timeout=10);assert result.returncode==0,result.stderr
                    actual=tree(applied)
                    if kind=='all':assert actual=={}
                    elif mode=='noop':assert actual=={n:originals[n] for n in selected} and content==b''
                    else:
                        expected={n:originals[n] for n in selected if n not in ['obsolete.txt','empty-old.txt']}
                        expected['greeting.go']=originals['greeting.go'].replace(b'"before"',b'"after"')
                        expected['nested/note.txt']=b'nested\n';expected['new-empty.txt']=b''
                        assert set(actual)==set(expected)|{'created_test.go'}
                        assert all(actual[n]==b for n,b in expected.items())
                        assert b'func TestCreated' in actual['created_test.go']
                    row['patch_sha256']=sha(content);row['manual_application_exact_tree_verified']=True
                else:
                    assert code!=0 and not patch.exists(),'refused session produced patch'
                    if mode not in ['cancel','pty-cancel']:
                        assert b'ANV_REVIEWED_DONE' in stdout
                        phase=b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n' if mode in ['binary','literal-refs','unapproved-delete'] else b'ANV: guard refused: reviewed workspace candidate read\n'
                        assert diagnostic==phase,stderr
                    row['refused_without_patch']=True
                assert resources()==before,'exact product resource sets not restored'
                assert all((source/n).read_bytes()==b for n,b in originals.items()),'host originals changed'
                assert original_metadata()==retained_metadata,'host original identity/mode/mtime changed'
                (out/(name+'.stdout')).write_bytes(stdout);(out/(name+'.stderr')).write_bytes(stderr)
                row.update(exit_code=code,stdout_sha256=sha(stdout),stderr_sha256=sha(stderr),
                           original_source_retained=True,exact_resource_sets_restored=True,
                           original_identity_mode_mtime_retained=True,
                           complete_transcript_eof_verified=True,
                           original_termios_restored=True if terminal else None)
                report['cases'].append(row)
            except BaseException as error:
                for channel in ['stdout','stderr']:
                    (out/(name+'.'+channel)).write_bytes(bytes(buffers[channel]))
                row.update(failed=True,error_type=type(error).__name__,error_message=str(error),
                           exit_code=proc.poll(),
                           original_termios_restored_before_fixture_cleanup=terminal_state['restored_before_close'])
                report['cases'].append(row)
                raise
            finally:close()
        assert resources()==baseline_resources
        report['qualification_pass']=True
except BaseException as error:
    report['failure']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
    raise
finally:
    publish_evidence(out,a.owner_uid,a.owner_gid,report)
