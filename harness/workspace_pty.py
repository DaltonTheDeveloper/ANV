"""Real Linux Docker terminal-session acceptance. Synthetic fixtures only."""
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
import struct
import subprocess
import sys
import termios
import time
import uuid

p=argparse.ArgumentParser()
for name in ['binary','legacy','legacy_digest','signed','signed_digest','public','image','output','config','original','project_original','runtime_state']:
    p.add_argument(name)
a=p.parse_args()
output=Path(a.output);output.mkdir(mode=0o700,exist_ok=False)
docker=next(str(x) for x in [Path('/usr/bin/docker'),Path('/usr/local/bin/docker')] if x.exists())
dc=[docker,'--config',a.config,'--host=unix:///var/run/docker.sock']
env={'PATH':'/usr/local/bin:/usr/bin:/bin'}
report={'classification':'ACTUAL_LINUX_DOCKER_PTY_SESSION_ONLY','guest_exit_status_verified':False,
        'full_product_completion':False,'qualification_pass':False,
        'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'host':{'system':platform.system(),'machine':platform.machine(),'kernel':platform.release()},'cases':[]}
native_arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine().lower()]
assert platform.system()=='Linux'

def call(argv,**kwargs):
    return subprocess.run(argv,capture_output=True,timeout=20,check=True,env=env,**kwargs)

def resources():
    return {kind:call(dc+args).stdout.decode().splitlines() for kind,args in [
        ('containers',['ps','-aq','--no-trunc','--filter=label=org.anv.run']),
        ('volumes',['volume','ls','-q','--filter=label=org.anv.run'])]}

def command(patch,program,project=False):
    if project:
        return [a.binary,'--runtime-state',a.runtime_state,'project-work-pty',a.public,a.signed,a.signed_digest,a.image,str(patch),'/probe',program]
    return [a.binary,'work-pty',a.legacy,a.legacy_digest,a.image,str(patch),'/probe',program]

def size(fd,rows,cols): fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))

def session(name,program='work-pty',project=False,action='edit'):
    patch=output/(name+'.patch');before_resources=resources()
    event_since=str(int(time.time())-1);guest_exec=None;container=None
    master,slave=os.openpty();size(slave,24,80);original=termios.tcgetattr(slave)
    resize_queries=0
    def setup():
        os.setsid();fcntl.ioctl(0,termios.TIOCSCTTY,0)
    process=None;selector=selectors.DefaultSelector();data=bytearray();diagnostics=bytearray()
    def pump(seconds=.1):
        for key,_ in selector.select(seconds):
            try:chunk=os.read(key.fd,8192)
            except OSError as e:
                if e.errno!=errno.EIO:raise
                chunk=b''
            if not chunk:
                selector.unregister(key.fd);continue
            (data if key.data=='terminal' else diagnostics).extend(chunk)
            assert len(data)+len(diagnostics)<=1024*1024,'unbounded synthetic output'
    def until(predicate,seconds=40):
        deadline=time.monotonic()+seconds
        while not predicate():
            assert time.monotonic()<deadline,'PTY marker timeout: '+name
            if process.poll() is not None:
                pump(0);assert predicate(),'PTY child stopped early: '+name+' '+repr(bytes(diagnostics))
                break
            pump()
    try:
        process=subprocess.Popen(command(patch,program,project),stdin=slave,stdout=slave,stderr=subprocess.PIPE,preexec_fn=setup,env=dict(env,ANV_SYNTHETIC_LEAK='synthetic-only'))
        selector.register(master,selectors.EVENT_READ,'terminal')
        selector.register(process.stderr,selectors.EVENT_READ,'diagnostics')
        if program=='work-pty':
            until(lambda:b'ANV_PTY_READY' in data)
            assert termios.tcgetattr(slave)!=original,'raw-mode control never changed host termios'
            until(lambda:b'ANV_PTY_GUEST_STDERR' in data)
            until(lambda:('ANV_PTY_ARCH='+native_arch).encode() in data)
            assert b'ANV_PTY_GUEST_STDERR' not in diagnostics,'guest stderr not merged into PTY'
            os.write(master,b'size\n');until(lambda:b'ANV_PTY_SIZE=24,80' in data)
            size(slave,40,100)
            deadline=time.monotonic()+5;next_query=0
            while b'ANV_PTY_SIZE=40,100' not in data:
                now=time.monotonic()
                assert now<deadline,'guest resize never observed'
                if now>=next_query:
                    os.write(master,b'size\n');resize_queries+=1
                    assert resize_queries<=21,'resize query rate exceeded'
                    next_query=now+.25
                pump(min(.1,max(0,next_query-time.monotonic())))
            if action=='edit':
                os.write(master,b'\x03');until(lambda:b'ANV_PTY_GUEST_INTERRUPT' in data)
                os.write(master,b'edit\n');until(lambda:b'ANV_PTY_EDIT_TEST_DONE' in data,90)
            elif action=='detach':
                os.write(master,b'prepare-detach\n');until(lambda:b'ANV_PTY_LIVE_BEFORE_DETACH' in data)
                assert process.poll() is None
                created=set(resources()['containers'])-set(before_resources['containers'])
                assert len(created)==1;container=created.pop()
                assert re.fullmatch('[0-9a-f]{64}',container)
                active=json.loads(call(dc+['inspect','--format={{json .ExecIDs}}',container]).stdout)
                assert type(active) is list and len(active)==1 and re.fullmatch('[0-9a-f]{64}',active[0]);guest_exec=active[0]
                os.write(master,b'\x10\x11')
            elif action=='cancel':
                process.send_signal(signal.SIGTERM)
            elif action=='fail':
                os.write(master,b'fail\n')
            elif action=='eof':
                os.write(master,b'\x04')
            else:raise AssertionError('unknown synthetic action')
        deadline=time.monotonic()+40
        while process.poll() is None:
            assert time.monotonic()<deadline,'PTY command did not finish'
            pump()
        for _ in range(4):pump(.02)
        restored=termios.tcgetattr(slave)==original
        assert restored,'full original termios not restored before fixture cleanup'
        # CLI versions differ on detach. Never convert a nonzero client status
        # into success or infer completion from its diagnostic text.
        expected_success=program=='work-pty' and (action=='edit' or action=='detach' and process.returncode==0)
        if expected_success:
            assert process.returncode==0 and patch.is_file(),repr(bytes(diagnostics))
            assert b'PTY session ended; patch exported for review (guest exit status unverified)' in data
            assert b'agent exit status' not in data
            content=patch.read_bytes();assert (b'"after"' if action=='edit' else b'"detached"') in content
            if action=='edit':assert b'ANV_PTY_SUBPROCESS' in data
            applied=output/(name+'-manual-apply');applied.mkdir(mode=0o700)
            (applied/'greeting.go').write_bytes(Path(a.project_original if project else a.original).read_bytes())
            applied_result=subprocess.run(['/usr/bin/patch','--batch','--fuzz=0','-p1'],input=content,cwd=applied,capture_output=True,timeout=10)
            assert applied_result.returncode==0,'review patch did not apply cleanly'
            assert (b'"after"' if action=='edit' else b'"detached"') in (applied/'greeting.go').read_bytes()
        else:
            assert process.returncode!=0 and not patch.exists(),'failed PTY session exposed patch'
            if program in ['work-link','work-oversize']:
                phase={'work-link':'workspace output validation','work-oversize':'workspace output copy'}[program]
                assert diagnostics.decode()=='ANV: guard refused: '+phase+'\n','unsafe-output case failed before its export control'
        assert resources()==before_resources,'PTY exact resources remain'
        detach_events=None
        if action=='detach':
            raw=call(dc+['events','--since',event_since,'--until',str(int(time.time())+1),'--format','{{json .}}','--filter','container='+container]).stdout
            detach_events=[json.loads(line) for line in raw.splitlines()]
            assert detach_events and all(e.get('Type')=='container' and e.get('Actor',{}).get('ID')==container and type(e.get('timeNano')) is int and e['timeNano']>0 for e in detach_events)
            pauses=[e['timeNano'] for e in detach_events if e.get('Action')=='pause']
            deaths=[e['timeNano'] for e in detach_events if e.get('Action')=='exec_die' and e.get('Actor',{}).get('Attributes',{}).get('execID')==guest_exec]
            assert len(deaths)==1,'detached execution terminal cleanup event missing'
            if expected_success:
                starts=[e['timeNano'] for e in detach_events if e.get('Action')=='exec_start: /probe work-pty' and e.get('Actor',{}).get('Attributes',{}).get('execID')==guest_exec]
                assert len(starts)==1 and pauses and starts[0]<max(pauses)<deaths[0],'detached guest did not remain live through export freeze'
        report['cases'].append(dict(case=name,projected=project,action=action,exit_code=process.returncode,
            runtime_state_enabled=project,session_outcome='snapshot_for_review' if expected_success else 'refused_without_patch',
            resize_queries=resize_queries,
            original_termios_restored=restored,patch_exported=patch.exists(),exact_resource_sets_restored=True,
            detached_execution_id=guest_exec,detach_events=detach_events,
            guest_exit_status_verified=False,stdout_sha256=hashlib.sha256(data).hexdigest(),
            terminal_output=data.decode(errors='replace'),diagnostics=diagnostics.decode(errors='replace')))
    except BaseException as error:
        try:
            before_repair=termios.tcgetattr(slave)
            terminal_fact={'original_termios_restored':before_repair==original,
                'original_termios_sha256':hashlib.sha256(repr(original).encode()).hexdigest(),
                'observed_termios_sha256':hashlib.sha256(repr(before_repair).encode()).hexdigest()}
        except (OSError,termios.error) as state_error:
            terminal_fact={'original_termios_restored':False,'observation_error_type':type(state_error).__name__}
        report['failure']={'case':name,'error_type':type(error).__name__,'message':str(error),
                           'resize_queries':resize_queries,
                           'before_fixture_repair':terminal_fact,'exit_code':process.poll() if process is not None else None,
                           'patch_exists':patch.exists(),'terminal_output':data.decode(errors='replace'),'diagnostics':diagnostics.decode(errors='replace')}
        raise
    finally:
        already_failing=sys.exc_info()[0] is not None
        repair_errors=[]
        try:
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    if 'failure' in report:report['failure']['fixture_forced_supervisor_kill']=True
                    process.kill();process.wait(timeout=5)
        except (OSError,subprocess.TimeoutExpired) as error:repair_errors.append(type(error).__name__)
        if report.get('failure',{}).get('case')==name:
            try:
                report['failure']['after_process_reap_before_fixture_repair']={
                    'exit_code':process.poll() if process is not None else None,
                    'original_termios_restored':termios.tcgetattr(slave)==original}
            except (OSError,termios.error) as error:
                report['failure']['after_process_reap_before_fixture_repair']={'observation_error_type':type(error).__name__}
        selector.close()
        try:termios.tcsetattr(slave,termios.TCSANOW,original) # Only AFTER assertions/failure capture.
        except (OSError,termios.error) as error:repair_errors.append(type(error).__name__)
        finally:
            for fd in [master,slave]:
                try:os.close(fd)
                except OSError as error:repair_errors.append(type(error).__name__)
            if process is not None and process.stderr is not None:process.stderr.close()
        if repair_errors:
            report.setdefault('fixture_cleanup_errors',[]).append({'case':name,'errors':repair_errors})
            if not already_failing:raise RuntimeError('synthetic PTY fixture cleanup failed')

try:
    report['runtime']={'image_id':a.image,'binary_sha256':hashlib.sha256(Path(a.binary).read_bytes()).hexdigest(),
                       'docker_version':json.loads(call(dc+['version','--format={{json .}}']).stdout)}
    # Independent real event source brackets the rejected pipe. Positive volume
    # events demonstrate the observer was live; resource snapshots supplement it.
    since=str(int(time.time())-1)
    event_process=subprocess.Popen(dc+['events','--since',since,'--format','{{json .}}','--filter','type=volume','--filter','type=container'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,bufsize=0)
    events=[];selection=selectors.DefaultSelector();selection.register(event_process.stdout,selectors.EVENT_READ)
    os.set_blocking(event_process.stdout.fileno(),False)
    event_buffer=bytearray();event_bytes=0;positive_controls=[]
    controls=[]
    report['pipe_refusal']={'refused_before_allocation_observation':False,'positive_event_controls':positive_controls,
                           'bracket_start':None,'bracket_end':None,'events':events,'observed_workspace_create_events':[]}
    def marker():
        global event_bytes
        name='anv-pty-observer-'+uuid.uuid4().hex
        created=call(dc+['volume','create','--label=org.anv.pty-observer='+name,name])
        assert created.stdout.decode().strip()==name
        owned=json.loads(call(dc+['volume','inspect',name]).stdout)[0]
        assert owned['Labels']=={'org.anv.pty-observer':name}
        controls.append(name) # Only an error-free original create receipt.
        deadline=time.monotonic()+5
        while not any(x.get('Actor',{}).get('ID')==name and x.get('Action')=='create' for x in events):
            assert time.monotonic()<deadline,'positive Docker event control missing'
            assert event_process.poll() is None,'Docker event observer stopped'
            if selection.select(.1):
                try:chunk=os.read(event_process.stdout.fileno(),16384)
                except BlockingIOError:continue
                assert chunk,'Docker event observer EOF'
                event_bytes+=len(chunk);assert event_bytes<=1024*1024,'Docker event byte bound'
                event_buffer.extend(chunk)
                while b'\n' in event_buffer:
                    line,_,tail=event_buffer.partition(b'\n');event_buffer[:]=tail
                    events.append(json.loads(line))
        control=next(x for x in events if x.get('Actor',{}).get('ID')==name and x.get('Action')=='create')
        assert control.get('Type')=='volume' and type(control.get('timeNano')) is int and control['timeNano']>0
        positive_controls.append({'id':name,'event_index':events.index(control),'event':control})
        return len(events)
    try:
        begin=marker();report['pipe_refusal']['bracket_start']=begin
        before=resources();patch=output/'pipe-refused.patch'
        refused=subprocess.run(command(patch,'work-pty'),input=b'synthetic\n',capture_output=True,env=env,timeout=10)
        assert refused.returncode!=0 and b'PTY requires' in refused.stderr and not patch.exists()
        end=marker();report['pipe_refusal']['bracket_end']=end
        allocation=[e for e in events[begin:end] if e.get('Action')=='create' and e.get('Actor',{}).get('ID') not in controls]
        report['pipe_refusal']['observed_workspace_create_events']=allocation
        assert not allocation,'pipe allocated workspace resources before refusal'
        assert resources()==before
        report['pipe_refusal']['refused_before_allocation_observation']=True
    except BaseException as error:
        report['pipe_failure']={'error_type':type(error).__name__,'message':str(error)}
        raise
    finally:
        report['pipe_refusal']['observer_bytes']=event_bytes
        report['pipe_refusal']['partial_event_bytes']=len(event_buffer)
        event_process.terminate();event_process.wait(timeout=5);selection.close()
        event_process.stdout.close();event_process.stderr.close()
        for name in controls:
            inspect=json.loads(call(dc+['volume','inspect',name]).stdout)[0]
            assert inspect['Labels']=={'org.anv.pty-observer':name}
            call(dc+['volume','rm',name])
    original=Path(a.original).read_bytes()
    project_original=Path(a.project_original).read_bytes()
    session('legacy-edit')
    session('signed-edit',project=True)
    session('detach-live',action='detach')
    session('external-cancel',action='cancel')
    session('client-nonzero',action='fail')
    session('stdin-eof',action='eof')
    session('link-refused',program='work-link',action='unsafe-export')
    session('oversize-refused',program='work-oversize',action='unsafe-export')
    assert Path(a.original).read_bytes()==original,'original source changed'
    assert Path(a.project_original).read_bytes()==project_original,'signed project source changed'
    report['original_source_unchanged']=True
    report['signed_original_source_unchanged']=True
    report['qualification_pass']=True
finally:
    (output/'pty.json').write_text(json.dumps(report,indent=2)+'\n')
print('workspace-real-pty-session-input-resize-interrupt-patch-detach-cancel-restoration=true')
