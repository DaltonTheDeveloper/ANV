"""Disposable hosted administrator fixture; no project/credential inputs."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import time

if not __debug__:
    raise RuntimeError('Optimized Python cannot qualify controlled service lifecycle')

PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
parser = argparse.ArgumentParser()
parser.add_argument('binary')
parser.add_argument('output')
args = parser.parse_args()
binary = pathlib.Path(args.binary).resolve()
output = pathlib.Path(args.output).resolve()
output.mkdir(mode=0o700, parents=True, exist_ok=False)
report = {'classification': 'ROOTFUL_LINUX_SERVICE_PROVISION_ONLY', 'production_workspace_admission': False,
          'full_product_completion': False, 'commands': [], 'checks': {}}
checks = report['checks']
prefix = ['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+PATH]
def admin(argv, expected=0, timeout=30):
    p = subprocess.run(prefix+list(map(str, argv)), env={'PATH':PATH}, capture_output=True, text=True, timeout=timeout)
    report['commands'].append({'argv':list(map(str,argv)), 'exit_code':p.returncode, 'stdout':p.stdout[:32768], 'stderr':p.stderr[:32768]})
    if expected is not None:
        assert p.returncode == expected, report['commands'][-1]
    return p
def refused(argv):
    assert admin(argv, expected=None, timeout=10).returncode != 0
def read(path):
    return admin(['/usr/bin/cat',path]).stdout
def stat_identity(path):
    return admin(['/usr/bin/stat','--format=%d:%i',path]).stdout.strip()
def child_state(pid):
    p=admin(['/usr/bin/python3','-c','import pathlib,sys;p=pathlib.Path("/proc/"+sys.argv[1]+"/stat");print(p.read_text().rsplit(")",1)[1].split()[0] if p.exists() else "gone")',pid],expected=None)
    return p.stdout.strip() if p.returncode==0 else 'unknown'
def start_time(pid):
    return admin(['/usr/bin/python3','-c','import pathlib,sys;print(pathlib.Path("/proc/"+sys.argv[1]+"/stat").read_text().rsplit(")",1)[1].split()[19])',pid]).stdout.strip()
def signal_owned(pid, executable, birth, sig):
    # pidfd prevents a checked PID from being reused before signal delivery.
    code='import os,pathlib,signal,sys;p=int(sys.argv[1]);fd=os.pidfd_open(p);assert os.readlink("/proc/%d/exe"%p)==sys.argv[2];assert pathlib.Path("/proc/%d/stat"%p).read_text().rsplit(")",1)[1].split()[19]==sys.argv[3];signal.pidfd_send_signal(fd,int(sys.argv[4]));os.close(fd)'
    admin(['/usr/bin/python3','-c',code,pid,executable,birth,int(sig)])
root=None
processes=[]
cleanup_ok=True
try:
    root=pathlib.Path(admin(['/usr/bin/mktemp','-d','/tmp/anv-svclife.XXXXXXXX']).stdout.strip())
    assert root.parent==pathlib.Path('/tmp') and re.fullmatch(r'anv-svclife\.[A-Za-z0-9]+',root.name)
    profile=root/'normal'
    admin([binary,'podman-service-init',profile])
    before=read(profile/'profile.json')
    refused([binary,'podman-service-init',profile])
    checks['create_only_private_provision']=True
    for kind in ['regular','symlink','socket']:
        socket=profile/'service.sock'
        code='import pathlib,socket,sys;p=pathlib.Path(sys.argv[1]);k=sys.argv[2];p.write_text("synthetic") if k=="regular" else p.symlink_to("/dev/null") if k=="symlink" else None\nif k=="socket":\n s=socket.socket(socket.AF_UNIX);s.bind(str(p));s.close()'
        admin(['/usr/bin/python3','-c',code,socket,kind])
        identity=stat_identity(socket)
        refused([binary,'podman-service',profile])
        assert stat_identity(socket)==identity, 'preexisting endpoint changed'
        admin(['/usr/bin/rm','--',socket])  # only the exact synthetic control
    checks['all_preexisting_endpoint_types_refused_unchanged']=True
    config=profile/'containers.conf'
    original=read(config)
    admin(['/usr/bin/python3','-c','import pathlib,sys;p=pathlib.Path(sys.argv[1]);p.write_text(p.read_text()+"# synthetic fault\\n")',config])
    refused([binary,'podman-service',profile])
    admin(['/usr/bin/python3','-c','import pathlib,sys;pathlib.Path(sys.argv[1]).write_text(sys.argv[2])',config,original])
    checks['config_tamper_refused']=True
    hook=profile/'hooks/synthetic.json'
    admin(['/usr/bin/touch',hook]);refused([binary,'podman-service',profile]);admin(['/usr/bin/rm','--',hook])
    checks['nonempty_hook_directory_refused']=True

    for mode in ['normal','supervisor-kill']:
        if mode=='supervisor-kill':
            profile=root/'forced';admin([binary,'podman-service-init',profile])
        log=output/(mode+'.log')
        with log.open('wb') as f:
            p=subprocess.Popen(prefix+[str(binary),'podman-service',str(profile)],env={'PATH':PATH,'ANV_SYNTHETIC_LEAK':'synthetic-only'},stdout=f,stderr=subprocess.STDOUT)
        entry={'p':p,'profile':profile,'supervisor':None,'child':None};processes.append(entry)
        deadline=time.monotonic()+35
        match=None
        while p.poll() is None and time.monotonic()<deadline:
            match=re.search(r'controlled rootful Podman service ready; supervisor PID ([0-9]+); service PID ([0-9]+);',log.read_text(errors='replace'))
            if match:break
            time.sleep(.05)
        assert match, 'controlled service never ready: '+log.read_text(errors='replace')
        entry.update(supervisor=int(match.group(1)),child=int(match.group(2)))
        assert admin(['/usr/bin/readlink','/proc/'+str(entry['supervisor'])+'/exe']).stdout.strip()==str(binary)
        assert admin(['/usr/bin/readlink','/proc/'+str(entry['child'])+'/exe']).stdout.strip()=='/usr/bin/podman'
        entry['supervisor_birth']=start_time(entry['supervisor']);entry['child_birth']=start_time(entry['child'])
        refused([binary,'podman-service',profile])
        checks['active_service_lease_refused']=True
        signal_owned(entry['supervisor'],str(binary),entry['supervisor_birth'],signal.SIGTERM if mode=='normal' else signal.SIGKILL)
        p.wait(timeout=20)
        deadline=time.monotonic()+10
        while child_state(entry['child']) not in ['gone','Z'] and time.monotonic()<deadline:time.sleep(.1)
        assert child_state(entry['child']) in ['gone','Z'], 'direct service child did not terminate in this tested profile'
        assert read(profile/'profile.json'), 'product deleted its provision'
        active=admin(['/usr/bin/test','-e',profile/'service.active'],expected=None).returncode==0
        if mode=='normal':
            assert not active, 'known reaped service retained unresolved marker'
        else:
            assert active, 'supervisor death lost its durable restart block'
            refused([binary,'podman-service',profile])
            checks['supervisor_death_attempt_marker_blocks_restart']=True
        checks['normal_cancel_reaps_child_and_retains_profile' if mode=='normal' else 'actual_supervisor_sigkill_direct_child_termination_observed']=True
    assert read(root/'normal/profile.json')==before
    report['qualification_pass']=all(checks.values())
except Exception as error:
    report['error']=str(error)
    report['qualification_pass']=False
finally:
    for entry in processes:
        p=entry['p']
        if p.poll() is None:
            try:
                if entry['supervisor'] is not None:
                    signal_owned(entry['supervisor'],str(binary),entry['supervisor_birth'],signal.SIGTERM)
                p.wait(timeout=20)
            except Exception:
                cleanup_ok=False
        if entry['child'] is not None and child_state(entry['child']) not in ['gone','Z']:
            cleanup_ok=False
        if entry['child'] is None and admin(['/usr/bin/test','-e',entry['profile']/'service.active'],expected=None).returncode==0:
            cleanup_ok=False  # unknown child/start outcome: retain the exact fixture
    if root is not None and cleanup_ok:
        admin(['/usr/bin/rm','-rf','--',root])
    checks['exact_synthetic_fixture_cleanup']=cleanup_ok
    report['qualification_pass']=report.get('qualification_pass',False) and cleanup_ok
    (output/'lifecycle.json').write_text(json.dumps(report,indent=2)+'\n')
print('ANV_SERVICE_LIFECYCLE='+json.dumps({'checks':checks,'qualification_pass':report['qualification_pass'],'production_workspace_admission':False,'error':report.get('error')},separators=(',',':')))
if not report['qualification_pass']:raise SystemExit(1)
