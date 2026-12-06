"""Actual synthetic native Linux Podman discovery; never product certification.

Runs a dedicated, empty, controlled rootful service on an ephemeral hosted CI VM.
No existing containers, storage, owner credentials or project inputs are used.
Product code never invokes sudo. Missing capabilities make this job fail.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import pathlib
import platform
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from publication_matrix import case_names as publication_cases, checkpoint as publication_checkpoint, parse_case as parse_publication_case
from podman_work_finite_cancel import validate_report as validate_finite_cancel_report
from finite_authority import validate_finite_authority_row
from podman_cleanup_receipt import validate_recovery_cases
from podman_capability_receipt import validate_capability
from podman_rejected_receipt import CLASSIFICATION as REJECTED_CLASSIFICATION, validate_rejected_row
from podman_pty_rejected_receipt import CLASSIFICATION as PTY_REJECTED_CLASSIFICATION, validate_pty_rejected_row
from podman_work_pty import complete_lines as terminal_complete_lines

PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
TMPFS = 'rw,nosuid,nodev,exec,size=134217728,mode=0700,uid=65534,gid=65534'


def validate_forward_prototype(report, image, original_tx, expected_binding):
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify forward evidence')
    assert set(report) == {'classification','transaction','container','volume','binding','records','trace','commands','original_identity','same_original_session','selected_export_verified','local_handles_closed','legacy_cleanup_refused','reopened_forward_refused','transaction_reuse_refused','administrator_exact_teardown','administrator_scope','producer_cleanup_requests','provider_order_qualified','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission'}
    assert report['classification'] == 'BASIC_FORWARD_ORDER_PROTOTYPE_ONLY'
    tx = hashlib.sha256(('ANV-FORWARD-PROTOTYPE-1/'+original_tx).encode()).hexdigest()[:32]
    cid, volume = report['container'], 'anv-work-'+tx
    assert report['transaction'] == tx != original_tx and report['volume'] == volume
    assert re.fullmatch('[0-9a-f]{64}', cid)
    for key in ['same_original_session', 'selected_export_verified', 'local_handles_closed', 'legacy_cleanup_refused', 'reopened_forward_refused', 'transaction_reuse_refused', 'administrator_exact_teardown']:
        assert report[key] is True
    for key in ['provider_order_qualified', 'full_fault_matrix_qualified', 'action_barrier', 'provider_recovery', 'workspace_admission']:
        assert report[key] is False
    assert report['producer_cleanup_requests'] == 0
    assert report['administrator_scope'] == 'separate-fixture-normal-acknowledged-receipts-only'
    binding = report['binding']
    assert binding == dict(expected_binding, transaction=tx)
    assert binding['image'] == 'sha256:'+image and binding['transaction'] == tx
    raw = [base64.b64decode(value, validate=True) for value in report['records']]
    assert len(raw) == 24
    records = [json.loads(value) for value in raw]
    kinds = ['intent','provider-gates-begin','volume-start','volume-ack','container-start','container-ack','start-begin','start-ack-native'] + ['exec-create-begin','exec-create-ack','exec-start-begin','exec-terminal-ack']*3 + ['pause-begin','pause-ack','unpause-begin','unpause-ack']
    assert [r['kind'] for r in records] == kinds
    for index, (record, value) in enumerate(zip(records, raw)):
        assert len(value) <= (20480 if index == 7 else 4096)
        assert record['domain'] == 'ANV-PODMAN-WORKSPACE-JOURNAL-2' and record['sequence'] == index
        assert re.fullmatch(r'unix:[0-9]+:[0-9]+', record['file_identity'])
        assert record['previous_file_identity'] == (records[index-1]['file_identity'] if index else '')
        assert record['previous_sha256'] == (hashlib.sha256(raw[index-1]).hexdigest() if index else '')
        assert record['container_id'] == (cid if index == 5 else '')
        assert ('execution_id' in record) == (index in [9,13,17])
    assert records[0]['intent']['binding'] == binding
    locator = records[7]['retirement']
    assert locator['binding'] == binding and locator['container_id'] == cid
    assert locator['init'] == report['original_identity']
    commands = report['commands']
    assert len(commands) == 3 and [x['exit_code'] for x in commands] == [0,1,124]
    exec_ids = [x['execution_id'] for x in commands]
    assert len(set(exec_ids)) == 3 and all(re.fullmatch('[0-9a-f]{64}', x) for x in exec_ids)
    for index, execution in zip([9,13,17], exec_ids):
        assert records[index]['execution_id'] == execution
    assert all(x['terminal'] is True and x['wire'] == {'status':101,'content_type':'tcp','upgrade':'application/vnd.docker.multiplexed-stream','connection':'Upgrade'} for x in commands)
    states = [('intent','', ''),('intent','', ''),('volume-start','', ''),('volume-ack','', ''),('container-start','', ''),('container-ack','', ''),('starting','start',''),('running','','')]
    for execution in exec_ids:
        states += [('running','exec-create',''),('running','exec-created',execution),('running','exec-start',execution),('running','','')]
    states += [('running','pause',''),('paused','',''),('paused','unpause',''),('running','','')]
    events = report['trace']
    assert events and len(events) < 4096
    assert [e['prefix']['record_count'] for e in events] == sorted(e['prefix']['record_count'] for e in events)
    requests, responses, durability = {}, {}, {}
    for index, event in enumerate(events):
        prefix = event['prefix']
        count = prefix['record_count']
        assert prefix['valid'] is True and type(count) is int and 2 <= count <= len(records)
        assert set(prefix) == {'record_count','tail_kind','tail_sha256','phase','pending','execution_id','valid'}
        assert prefix['tail_kind'] == kinds[count-1] and prefix['tail_sha256'] == hashlib.sha256(raw[count-1]).hexdigest()
        assert (prefix['phase'],prefix['pending'],prefix['execution_id']) == states[count-1]
        stage = event['stage']
        if stage in ['file-sync','file-close','directory-sync']:
            assert not event.get('connection') and (count,stage) not in durability
            durability[count,stage] = index
        else:
            connection = event['connection']
            assert type(connection) is int and connection > 0
            if stage == 'request-write':
                assert connection not in requests and event['method'] in ['GET','POST']
                requests[connection] = (index,event)
            else:
                assert stage == 'response-header' and connection not in responses
                responses[connection] = (index,event)
    assert set(requests) == set(responses) == set(range(1,len(requests)+1))
    for connection, (index,event) in requests.items():
        response_index, response = responses[connection]
        assert response_index > index and response['prefix'] == event['prefix']
    for count in range(3,25):
        indexes = [durability[count,stage] for stage in ['file-sync','file-close','directory-sync']]
        assert indexes == sorted(indexes)
        if count < 24:
            assert durability[count,'directory-sync'] < durability[count+1,'file-sync']
    posts = [(connection,index,event) for connection,(index,event) in requests.items() if event['method'] == 'POST']
    posts.sort(key=lambda x:x[1])
    route = '/v4.9.3/libpod/'
    resources = ['volumes/create','containers/create','containers/'+cid+'/start']
    for execution in exec_ids:
        resources += ['containers/'+cid+'/exec','exec/'+execution+'/start']
    resources += ['containers/'+cid+'/pause','containers/'+cid+'/unpause']
    assert len(posts) == 11 and [x[2]['resource'] for x in posts] == [route+x for x in resources]
    statuses = [201,201,204]+[201,101]*3+[204,204]
    for (connection,index,event),count,status in zip(posts,[3,5,7,9,11,13,15,17,19,21,23],statuses):
        assert event['prefix']['record_count'] == count
        assert durability[count,'directory-sync'] < index
        response_index,response = responses[connection]
        assert response['status'] == status
        assert response_index < durability[count+1,'file-sync']
        if count in [11,15,19]:
            assert event['prefix']['execution_id'] == exec_ids[[11,15,19].index(count)]
            assert event['prefix']['pending'] == 'exec-start'
    gets = [(connection,index,event) for connection,(index,event) in requests.items() if event['method'] == 'GET']
    allowed = {'images/'+image+'/json','volumes/'+volume+'/exists','containers/anv-'+tx+'/exists?external=false'} | {'exec/'+execution+'/json' for execution in exec_ids} | {'containers/'+cid+'/archive?path=%2Fwork%2Fselected.txt'}
    assert all(event['resource'] in {route+x for x in allowed} for _,_,event in gets)
    initial = [x for x in gets if x[2]['prefix']['record_count'] == 2]
    assert [x[2]['resource'] for x in initial] == [route+'images/'+image+'/json',route+'volumes/'+volume+'/exists',route+'containers/anv-'+tx+'/exists?external=false']
    assert [responses[x[0]][1]['status'] for x in initial] == [200,404,404]
    assert all(responses[x[0]][0] < durability[3,'file-sync'] for x in initial)
    for execution,create_count,start_count in zip(exec_ids,[9,13,17],[11,15,19]):
        created = [x for x in gets if x[2]['resource'] == route+'exec/'+execution+'/json' and x[2]['prefix']['record_count'] == create_count]
        terminal = [x for x in gets if x[2]['resource'] == route+'exec/'+execution+'/json' and x[2]['prefix']['record_count'] == start_count]
        assert len(created) == 1 and terminal
        for reads,count in [(created,create_count),(terminal,start_count)]:
            connection,_,_ = next(x for x in posts if x[2]['prefix']['record_count'] == count)
            request_response = responses[connection][0]
            for read_connection,read_index,_ in reads:
                response_index,response = responses[read_connection]
                assert response['status'] == 200 and request_response < read_index < response_index < durability[count+1,'file-sync']
    archives = [x for x in gets if '/archive?' in x[2]['resource']]
    assert len(archives) == 1 and archives[0][2]['prefix']['record_count'] == 22 and responses[archives[0][0]][1]['status'] == 200


def validate_local_publication_fault(report, scenario, image, original_tx, expected_binding):
    """Two scoped native probes; never full fault/barrier/recovery authority."""
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify publication evidence')
    assert scenario in ['sync-before-exec', 'phase-during-ack']
    assert set(report) == {'classification','scenario','transaction','container','binding','original_identity','injected','published_records','unpromoted_tail','journal_poisoned','fixture_deadline_exceeded','phase_observation','administrator_unpause','trace','producer_post_count','subsequent_requests','result_withheld','export_withheld','local_handles_closed','immutable_cleanup_refused','administrator_exact_teardown','administrator_scope','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission'}
    assert report['classification'] == 'SCOPED_NATIVE_LOCAL_PUBLICATION_REFUSAL_ONLY' and report['scenario'] == scenario
    tx = hashlib.sha256(('ANV-LIVE-PUBLICATION-FAULT-1/'+scenario+'/'+original_tx).encode()).hexdigest()[:32]
    cid, volume = report['container'], 'anv-work-'+tx
    assert report['transaction'] == tx != original_tx and re.fullmatch('[0-9a-f]{64}', cid)
    assert report['binding'] == dict(expected_binding, transaction=tx)
    assert report['binding']['image'] == 'sha256:'+image
    for key in ['injected','result_withheld','export_withheld','local_handles_closed','immutable_cleanup_refused','administrator_exact_teardown']:
        assert report[key] is True
    for key in ['fixture_deadline_exceeded','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission']:
        assert report[key] is False
    assert report['subsequent_requests'] == 0
    assert report['administrator_scope'] == 'separate-fixture-normal-acknowledged-receipts-only'
    sync = scenario == 'sync-before-exec'
    assert report['journal_poisoned'] is sync and report['administrator_unpause'] is (not sync)
    raw = [base64.b64decode(value, validate=True) for value in report['published_records']]
    assert len(raw) == (8 if sync else 10)
    if sync:
        raw.append(base64.b64decode(report['unpromoted_tail'], validate=True))
        assert report['phase_observation'] == {'identity':{'pid':0,'birth':'','cgroup':''},'frozen':False,'checks':None}
    else:
        assert report['unpromoted_tail'] is None
        observation = report['phase_observation']
        assert set(observation) == {'identity','frozen','checks'}
        assert observation['identity'] == report['original_identity'] and observation['frozen'] is False
        assert set(observation['checks']) == {'native_proc_and_cgroup2','pidfd_and_birth_binding','uid_caps_nnp_seccomp','private_namespaces','loopback_only_network','readonly_root_bounded_tmpfs','effective_resources','effective_freezer_state'}
        assert all(value is True for value in observation['checks'].values())
    records = [json.loads(value) for value in raw]
    kinds = ['intent','provider-gates-begin','volume-start','volume-ack','container-start','container-ack','start-begin','start-ack-native'] + (['exec-create-begin'] if sync else ['pause-begin','pause-ack'])
    assert [record['kind'] for record in records] == kinds
    for index, (record,value) in enumerate(zip(records,raw)):
        assert len(value) <= (20480 if index == 7 else 4096)
        assert record['domain'] == 'ANV-PODMAN-WORKSPACE-JOURNAL-2' and record['sequence'] == index
        assert re.fullmatch(r'unix:[0-9]+:[0-9]+',record['file_identity'])
        assert record['previous_file_identity'] == (records[index-1]['file_identity'] if index else '')
        assert record['previous_sha256'] == (hashlib.sha256(raw[index-1]).hexdigest() if index else '')
        assert record['container_id'] == (cid if index == 5 else '') and 'execution_id' not in record
    assert records[0]['intent']['binding'] == report['binding']
    locator = records[7]['retirement']
    assert locator['binding'] == report['binding'] and locator['container_id'] == cid and locator['init'] == report['original_identity']
    assert report['original_identity']['pid'] > 0 and report['original_identity']['birth']
    assert report['original_identity']['cgroup'].endswith('/libpod-'+cid)
    states = [('intent','',''),('intent','',''),('volume-start','',''),('volume-ack','',''),('container-start','',''),('container-ack','',''),('starting','start',''),('running','','')]
    states += [('running','exec-create','')] if sync else [('running','pause',''),('paused','','')]
    events, durability, requests, responses = report['trace'], {}, {}, {}
    assert events and len(events) < 4096
    assert [e['prefix']['record_count'] for e in events] == sorted(e['prefix']['record_count'] for e in events)
    for index,event in enumerate(events):
        prefix = event['prefix']
        count = prefix['record_count']
        assert set(prefix) == {'record_count','tail_kind','tail_sha256','phase','pending','execution_id','valid'}
        assert prefix['valid'] is True and type(count) is int and 2 <= count <= len(raw)
        assert prefix['tail_kind'] == kinds[count-1] and prefix['tail_sha256'] == hashlib.sha256(raw[count-1]).hexdigest()
        assert (prefix['phase'],prefix['pending'],prefix['execution_id']) == states[count-1]
        stage = event['stage']
        if stage in ['file-sync','file-close','directory-sync']:
            assert not event.get('connection') and (count,stage) not in durability
            durability[count,stage] = index
        else:
            connection = event['connection']
            assert type(connection) is int and connection > 0
            if stage == 'request-write':
                assert connection not in requests and event['method'] in ['GET','POST']
                requests[connection] = (index,event)
            else:
                assert stage == 'response-header' and connection not in responses
                responses[connection] = (index,event)
    assert set(requests) == set(responses) == set(range(1,len(requests)+1))
    for connection,(index,event) in requests.items():
        response_index,response = responses[connection]
        assert response_index > index and response['prefix'] == event['prefix']
    last = 8 if sync else 10
    expected_durability = {(count,stage) for count in range(3,last+1) for stage in ['file-sync','file-close','directory-sync']}
    if sync:
        expected_durability.add((9,'file-sync'))
    assert set(durability) == expected_durability
    for count in range(3,last+1):
        indexes = [durability[count,stage] for stage in ['file-sync','file-close','directory-sync']]
        assert indexes == sorted(indexes)
        if count < len(raw):
            assert durability[count,'directory-sync'] < durability[count+1,'file-sync']
    route = '/v4.9.3/libpod/'
    posts = sorted([(index,event,connection) for connection,(index,event) in requests.items() if event['method'] == 'POST'])
    resources = ['volumes/create','containers/create','containers/'+cid+'/start'] + ([] if sync else ['containers/'+cid+'/pause'])
    assert report['producer_post_count'] == len(posts) == len(resources)
    assert [event['resource'] for _,event,_ in posts] == [route+x for x in resources]
    for (index,event,connection),count,status in zip(posts,[3,5,7,9],[201,201,204,204]):
        assert event['prefix']['record_count'] == count and durability[count,'directory-sync'] < index
        response_index,response = responses[connection]
        assert response['status'] == status and response_index < durability[count+1,'file-sync']
    gets = [(index,event,connection) for connection,(index,event) in requests.items() if event['method'] == 'GET']
    initial = ['images/'+image+'/json','volumes/'+volume+'/exists','containers/anv-'+tx+'/exists?external=false']
    assert [event['resource'] for _,event,_ in gets] == [route+x for x in initial]
    assert [responses[connection][1]['status'] for _,_,connection in gets] == [200,404,404]
    assert all(event['prefix']['record_count'] == 2 and responses[connection][0] < durability[3,'file-sync'] for _,event,connection in gets)


def main():
    if not __debug__:
        raise RuntimeError('Optimized Python cannot qualify a backend')
    parser = argparse.ArgumentParser()
    parser.add_argument('arch', choices=['amd64', 'arm64'])
    parser.add_argument('output')
    parser.add_argument('--managed-service', action='store_true')
    parser.add_argument('--work-flow', action='store_true')
    parser.add_argument('--work-shard', choices=['legacy','signed','recovery','cli-legacy','cli-signed','cli-legacy-rejected','cli-signed-rejected','cli-legacy-authority','cli-signed-authority','finite-legacy-cancel','finite-signed-cancel','pty-legacy','pty-signed','pty-legacy-rejected','pty-signed-rejected','pty-legacy-authority','pty-signed-authority','pty-legacy-cancel','pty-signed-cancel','pty-legacy-detach','pty-signed-detach','pty-legacy-hangup','pty-signed-hangup','remote-signed'])
    parser.add_argument('--publication-shard', choices=['exec','phase'])
    args = parser.parse_args()
    if args.publication_shard and not args.managed_service:
        parser.error('publication shards require a dedicated managed service')
    if args.work_flow and (not args.managed_service or args.publication_shard):
        parser.error('finite Work acceptance requires its dedicated managed service without a publication shard')
    if bool(args.work_shard) != args.work_flow:
        parser.error('finite Work acceptance requires an explicit legacy/signed/recovery shard and --work-flow together')
    if args.work_flow:
        assert not subprocess.check_output(['git', 'status', '--porcelain']), 'actual Work acceptance requires clean pinned source'
    output = pathlib.Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {'classification': 'SYNTHETIC_DISCOVERY_ONLY', 'production_backend_enabled': False,
              'full_product_completion': False, 'rootful_not_rootless': True,
              'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'host': {'system': platform.system(), 'machine': platform.machine(), 'kernel': platform.release()},
              'commands': [], 'required_capabilities': {}}
    retain_cancel_fixture = bool(args.work_shard and args.work_shard.endswith(('-cancel','-detach','-hangup')))
    caps = report['required_capabilities']
    temporary = pathlib.Path(tempfile.mkdtemp(prefix='anv-podman-discovery-'))
    service, server_socket, server_thread = None, None, None
    managed_root, managed_pid, managed_child, managed_binary = None, None, None, None
    names = []
    container_names = {}
    volume = None
    lifecycle_volume = None
    lifecycle_pending = False
    forward_pending = False
    work_pending = False
    additional_ownership = {}
    token = uuid.uuid4().hex
    env = {'PATH': PATH, 'HOME': str(temporary / 'home'), 'CONTAINERS_CONF': str(temporary / 'containers.conf'),
           'CONTAINERS_REGISTRIES_CONF': str(temporary / 'registries.conf'), 'REGISTRY_AUTH_FILE': str(temporary / 'auth.json')}
    client = ['/usr/bin/podman', '--remote', '--url=unix://'+str(temporary / 'podman.sock')]
    def call(argv, stdin=None, expected=0, custom_env=None, timeout=60):
        p = subprocess.run(list(map(str, argv)), input=stdin, capture_output=True, timeout=timeout, env=custom_env if custom_env is not None else env)
        entry = {'argv': list(map(str, argv)), 'exit_code': p.returncode, 'stdout_bytes': len(p.stdout),
                 'stdout_sha256': hashlib.sha256(p.stdout).hexdigest(), 'stderr': p.stderr.decode(errors='replace')[:16000]}
        if b'\0' not in p.stdout:
            entry['stdout'] = p.stdout.decode(errors='replace')[:100000]
        report['commands'].append(entry)
        if expected is not None and p.returncode != expected:
            raise RuntimeError('Command refused: '+repr(entry))
        return p
    def pod(*argv, **kwargs):
        return call([*client, *argv], **kwargs)
    def inspect(name):
        values = json.loads(pod('inspect', name).stdout)
        assert len(values) == 1
        return values[0]
    def create(argv):
        name = 'anv-discovery-'+uuid.uuid4().hex
        names.append(name)
        cid = pod('create', '--name='+name, '--label=org.anv.discovery='+token, *argv).stdout.decode().strip()
        assert len(cid) == 64 and all(c in '0123456789abcdef' for c in cid)
        container_names[cid] = name
        return cid
    def strict(image, entry='/probe', command_args=(), mount=None):
        flags = ['--network=none', '--user=65534:65534', '--cap-drop=ALL', '--security-opt=no-new-privileges=true',
                 '--read-only', '--read-only-tmpfs=false', '--unsetenv-all', '--http-proxy=false', '--env=PATH='+PATH,
                 '--env=HOME=/', '--env=HOSTNAME=anv',
                 '--ipc=none', '--pid=private', '--uts=private', '--cgroupns=private', '--pids-limit=64', '--memory=256m',
                 '--cpus=1', '--workdir=/', '--hostname=anv', '--log-driver=none', '--entrypoint='+entry]
        if mount:
            flags.append('--volume='+mount)
        return create([*flags, image, *command_args])
    def frozen_file(cid, name):
        p = pod('cp', cid+':/work/'+name, '-', expected=None)
        if p.returncode:
            return None
        try:
            with tarfile.open(fileobj=io.BytesIO(p.stdout), mode='r:') as archive:
                entries = archive.getmembers()
                if len(entries) != 1 or entries[0].name != name or not entries[0].isfile() or entries[0].size > 4096:
                    return None
                return archive.extractfile(entries[0]).read()
        except tarfile.TarError:
            return None
    def kernel(facts):
        s = facts['status']
        return facts['uid'] == facts['gid'] == 65534 and s['NoNewPrivs'] == '1' and s['Seccomp'] == '2' and all(int(s[k], 16) == 0 for k in ['CapEff', 'CapPrm', 'CapBnd'])
    def host_kernel(cid, phase, observer_namespace=False):
        assert args.managed_service and re.fullmatch(r'[0-9a-f]{64}', cid)
        argv = ['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                'ANV_PODMAN_KERNEL_CID='+cid,'ANV_PODMAN_KERNEL_PHASE='+phase,
                'ANV_PODMAN_KERNEL_VOLUME='+volume,'ANV_PODMAN_KERNEL_TRANSACTION='+token]
        if observer_namespace:
            argv += ['/usr/bin/unshare','--mount','--fork','--propagation=private']
        p = call([*argv,profile_test,'-test.run=^TestPodmanNativeKernelMeasurement$','-test.count=1','-test.v'],expected=None)
        if p.returncode:
            # Metadata only under this exact new synthetic profile. No contents,
            # target root traversal, process environment or arbitrary host path.
            code = 'import json,os,pathlib,stat,sys;p=pathlib.Path(sys.argv[1]);v=sys.argv[2];out={}\nfor n in ["graph","graph/volumes","graph/volumes/"+v,"graph/volumes/"+v+"/_data"]:\n q=p/n;s=q.lstat();f=os.statvfs(q);out[n]={"uid":s.st_uid,"gid":s.st_gid,"mode":oct(s.st_mode),"device":s.st_dev,"inode":s.st_ino,"blocks":f.f_blocks,"block_size":f.f_frsize}\nprint(json.dumps(out))'
            diagnostic = call(['/usr/bin/sudo','-n','/usr/bin/python3','-c',code,profile,volume],expected=None)
            if diagnostic.returncode == 0:
                report['kernel_failed_volume_metadata'] = json.loads(diagnostic.stdout)
            actual = inspect(cid)
            assert actual['Id'] == cid and isinstance(actual['State']['Pid'],int) and actual['State']['Pid'] > 0
            code = '''import json,os,pathlib,select,stat,sys
pid=int(sys.argv[1]);cid=sys.argv[2]
assert pid>0 and len(cid)==64 and all(c in '0123456789abcdef' for c in cid)
pidfd=os.pidfd_open(pid,0);poll=select.poll();poll.register(pidfd,select.POLLIN)
procfd=os.open('/proc/'+str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
def read(name,limit):
 fd=os.open(name,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=procfd)
 with os.fdopen(fd,'rb') as f:
  assert stat.S_ISREG(os.fstat(f.fileno()).st_mode)
  b=f.read(limit+1);assert len(b)<=limit
 return b.decode()
def birth():
 s=read('stat',16384);assert s.startswith(str(pid)+' (');f=s.rsplit(')',1)[1].split()
 assert len(f)>=20 and f[0] not in ['Z','X'] and f[19].isdecimal()
 return f[19]
def group():
 s=read('cgroup',4096).removesuffix('\\n');assert s.startswith('0::/') and '\\n' not in s
 p=pathlib.PurePosixPath(s[3:]);assert p.name=='libpod-'+cid and str(p)==s[3:] and '..' not in p.parts
 return s
assert not poll.poll(0)
before=(birth(),group())
raw_status=read('status',32768);raw_mounts=read('mountinfo',131072)
after=(birth(),group());assert before==after and not poll.poll(0)
out=[]
for line in raw_mounts.splitlines():
 left,right=line.split(' - ',1);l=left.split();r=right.split();super_options={}
 for entry in r[2].split(','):
  k,_,v=entry.partition('=');super_options[k]=v if k in ['size','mode','uid','gid','ptmxmode'] else '<present>'
 out.append({'target':l[4],'root':l[3] if l[3] in ['/','/null','/sys','/bus','/fs','/irq','/sysrq-trigger'] else '<subpath>','device':l[2],'filesystem':r[0],'source':r[1] if '/' not in r[1] else '<path>','flags':l[5],'propagation':l[6:],'super_options':super_options})
status={}
for line in raw_status.splitlines():
 k,_,v=line.partition(':')
 if k in ['Name','Pid','PPid','Uid','Gid','Groups','CapInh','CapPrm','CapEff','CapBnd','CapAmb','NoNewPrivs','Seccomp','NSpid']:status[k]=v.strip()
print(json.dumps({'mounts':out,'status_fields':status,'cgroup':before[1],'pid':pid,'birth':before[0],'binding_stable':True}))
os.close(procfd);os.close(pidfd)
'''
            diagnostic = call(['/usr/bin/sudo','-n','/usr/bin/python3','-c',code,str(actual['State']['Pid']),cid],expected=None)
            if diagnostic.returncode == 0:
                after = inspect(cid)
                if after['Id']==cid and after['State']['Pid']==actual['State']['Pid'] and after['State']['StartedAt']==actual['State']['StartedAt']:
                    report['kernel_failed_host_fields'] = json.loads(diagnostic.stdout)
            raise RuntimeError('Actual host kernel fixture refused: '+p.stdout.decode(errors='replace')[:4000])
        observations = [json.loads(line.split('ANV_KERNEL_OBSERVATION=',1)[1]) for line in p.stdout.decode().splitlines() if line.startswith('ANV_KERNEL_OBSERVATION=')]
        assert len(observations) == 1 and observations[0]['phase'] == phase
        report.setdefault('host_kernel_measurements',[]).append(observations[0])
        return observations[0]
    cleanup_ok = True
    try:
        assert platform.system() == 'Linux'
        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine().lower()]
        assert arch == args.arch
        for executable in ['/usr/bin/podman', '/usr/bin/sudo']:
            info = os.stat(executable)
            assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0
        for directory in ['home', 'hooks', 'context', 'engine-run']:
            (temporary / directory).mkdir(mode=0o700)
        (temporary / 'auth.json').write_text('{"auths":{}}\n')
        (temporary / 'registries.conf').write_text('unqualified-search-registries = []\n')
        (temporary / 'mounts.conf').write_text('')
        config = '[containers]\nenv = []\nenv_host = false\nhttp_proxy = false\nmounts = []\ndefault_sysctls = []\n[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\nhooks_dir = ['+json.dumps(str(temporary / 'hooks'))+']\n'
        (temporary / 'containers.conf').write_text(config)
        report['server_config_sha256'] = hashlib.sha256(config.encode()).hexdigest()
        build_env = dict(os.environ, GOOS='linux', GOARCH=args.arch, CGO_ENABLED='0', GOFLAGS='', GOENV='off', GOWORK='off', GOTOOLCHAIN='local')
        observed = call(['go', 'env', 'GOHOSTOS', 'GOHOSTARCH'], custom_env=build_env).stdout.decode().split()
        assert observed == ['linux', args.arch]
        call(['go', 'build', '-trimpath', '-o', temporary / 'context/probe', './harness/backendprobe'], custom_env=build_env)
        if args.work_flow:
            call(['go', 'build', '-trimpath', '-o', temporary / 'context/work-probe', './harness/probe'], custom_env=build_env)
            goroot = call(['go', 'env', 'GOROOT'], custom_env=build_env).stdout.decode().strip()
            shutil.copytree(goroot, temporary / 'context/go')
            if args.work_shard == 'remote-signed':
                call(['go', 'build', '-trimpath', '-buildvcs=false', '-o', temporary / 'remote-peer', './harness/remotefixture'], custom_env=build_env)
        # Compile before starting the15s-idle fixture service. A cold compiler
        # must not outlive that deadline while owned resources await cleanup.
        profile_test = temporary / 'podman-profile.test'
        call(['go', 'test', '-c', '-o', profile_test, './internal/guard'], custom_env=build_env)
        if args.managed_service:
            managed_binary = temporary / 'anv-service'
            # Match the native candidate's executable bytes, not a debug/VCS
            # variant, for actual owner-CLI acceptance as well as service setup.
            call(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w -buildid=', '-o', managed_binary, './cmd/anv'], custom_env=build_env)
        runtime = temporary / 'context/runtime'
        for tool in ['/bin/tar', '/bin/sleep', '/bin/sh'] + (['/usr/bin/base64'] if args.work_flow else []):
            destination_root = temporary / 'context/work-runtime' if tool == '/usr/bin/base64' else runtime
            dependencies = call(['/usr/bin/ldd', tool]).stdout.decode().split()
            for path in {tool, *(x for x in dependencies if x.startswith('/') and pathlib.Path(x).is_file())}:
                dest = destination_root / path.lstrip('/')
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest, follow_symlinks=True)
        runtime_roots = [runtime] + ([temporary / 'context/work-runtime'] if args.work_flow else [])
        for tree in runtime_roots:
            for directory in [tree, *(p for p in tree.rglob('*') if p.is_dir())]:
                directory.chmod(0o755)
        (temporary / 'context/control').mkdir()
        (temporary / 'context/control/marker').write_text('synthetic writable control\n')
        (temporary / 'context/Dockerfile').write_text('FROM scratch\nENV PATH='+PATH+'\nCOPY --chmod=0755 probe /probe\nCOPY --chmod=0755 runtime /\nCOPY --chown=65534:65534 --chmod=0700 control /control\n')
        runtime_exe = next(p for p in ['/usr/bin/crun', '/usr/bin/runc'] if pathlib.Path(p).is_file())
        server_argv = ['/usr/bin/podman', '--root='+str(temporary / 'graph'), '--runroot='+str(temporary / 'run'),
                       '--storage-driver=vfs', '--cgroup-manager=cgroupfs', '--events-backend=file', '--runtime='+runtime_exe,
                       '--hooks-dir='+str(temporary / 'hooks'), '--default-mounts-file='+str(temporary / 'mounts.conf'),
                       'system', 'service', '--time=15', 'unix://'+str(temporary / 'podman.sock')]
        report['server_argv'] = server_argv
        server_env = dict(env, XDG_RUNTIME_DIR=str(temporary / 'engine-run'))
        if args.managed_service:
            # Explicit hosted administrator only; product code never sudo.
            report['managed_dependency_metadata'] = {}
            for dependency in ['/usr/bin/podman','/usr/bin/conmon','/usr/bin/crun','/usr/bin/runc','/usr/share/containers/seccomp.json']:
                try:
                    link = os.lstat(dependency); target = os.stat(dependency)
                    report['managed_dependency_metadata'][dependency] = {'link_uid':link.st_uid,'link_mode':oct(link.st_mode),'uid':target.st_uid,'mode':oct(target.st_mode),'links':target.st_nlink,'resolved':os.path.realpath(dependency)}
                except OSError as error:
                    report['managed_dependency_metadata'][dependency] = {'error_type':type(error).__name__}
            managed_root = pathlib.Path(call(['/usr/bin/sudo', '-n', '/usr/bin/mktemp', '-d', '/tmp/anv-managed.XXXXXXXX']).stdout.decode().strip())
            assert managed_root.parent == pathlib.Path('/tmp') and re.fullmatch(r'anv-managed\.[A-Za-z0-9]+', managed_root.name)
            profile = managed_root / 'profile'
            call(['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+PATH, managed_binary, 'podman-service-init', profile])
            with (output / 'server.log').open('wb') as server_log:
                service = subprocess.Popen(['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+PATH, str(managed_binary), 'podman-service', str(profile)], stdout=server_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic()+35
            while service.poll() is None and time.monotonic() < deadline:
                text = (output / 'server.log').read_text(errors='replace')
                match = re.search(r'controlled rootful Podman service ready; supervisor PID ([0-9]+); service PID ([0-9]+);', text)
                if match:
                    managed_pid, managed_child = int(match.group(1)), int(match.group(2)); break
                time.sleep(.05)
            assert managed_pid is not None, 'product service readiness failed: '+(output / 'server.log').read_text(errors='replace')
            assert call(['/usr/bin/sudo', '-n', '/usr/bin/readlink', '/proc/'+str(managed_pid)+'/exe']).stdout.decode().strip() == str(managed_binary)
            assert call(['/usr/bin/sudo', '-n', '/usr/bin/readlink', '/proc/'+str(managed_child)+'/exe']).stdout.decode().strip() == '/usr/bin/podman'
            client = ['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', *(k+'='+v for k,v in env.items()), '/usr/bin/podman', '--remote', '--url=unix://'+str(profile / 'service.sock')]
            report['managed_service'] = {'classification': 'PRODUCT_PROVISIONER_ONLY_NOT_WORK_ADMISSION', 'profile': str(profile), 'supervisor_pid': managed_pid}
            report['managed_supervisor_argv'] = [str(managed_binary), 'podman-service', str(profile)]
            report['server_argv'] = call(['/usr/bin/sudo','-n','/usr/bin/cat','/proc/'+str(managed_child)+'/cmdline']).stdout.decode().rstrip('\0').split('\0')
            report['managed_provision'] = json.loads(call(['/usr/bin/sudo', '-n', '/usr/bin/cat', profile / 'profile.json']).stdout)
            report['fixture_client_config_sha256'] = report['server_config_sha256']
            report['server_config_sha256'] = hashlib.sha256(call(['/usr/bin/sudo','-n','/usr/bin/cat',profile/'containers.conf']).stdout).hexdigest()
            assert report['server_config_sha256'] == report['managed_provision']['file_sha256']['containers.conf']
            # An already held lease must refuse a second foreground service.
            p = call(['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+PATH, managed_binary, 'podman-service', profile], expected=None)
            assert p.returncode != 0
            caps['managed_service_single_owner_lease'] = True
            # The product read-only API authenticates SO_PEERCRED on the actual
            # HTTP connection, rather than preflighting one CLI socket and then
            # trusting a second, separately opened connection.
            call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,managed_binary,'podman-service-check',profile])
            api_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,'ANV_PODMAN_SERVICE_PROFILE='+str(profile),profile_test,'-test.run=^TestPodmanAuthenticatedAPIService$','-test.count=1','-test.v'])
            observations = [json.loads(line.split('ANV_AUTHENTICATED_API_OBSERVATION=',1)[1]) for line in api_test.stdout.decode().splitlines() if line.startswith('ANV_AUTHENTICATED_API_OBSERVATION=')]
            assert len(observations) == 1 and observations[0]['same_authenticated_request_connection'] is True and observations[0]['changed_authority_refused'] is True
            report['authenticated_service_api'] = observations[0]
            caps['managed_service_authenticated_request_transport'] = True
            tool_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                              'ANV_PODMAN_SERVICE_PROFILE='+str(profile),profile_test,
                              '-test.run=^TestPodmanToolFingerprintParity$','-test.count=1','-test.v'])
            tool_rows = [json.loads(line.split('ANV_TOOL_FINGERPRINT_PARITY=',1)[1]) for line in tool_test.stdout.decode().splitlines() if line.startswith('ANV_TOOL_FINGERPRINT_PARITY=')]
            assert len(tool_rows) == 1
            tool_durations = re.findall(r'(?m)^--- PASS: TestPodmanToolFingerprintParity \(([0-9.]+)s\)$', tool_test.stdout.decode())
            assert len(tool_durations) == 1
            tool_row = tool_rows[0]
            assert set(tool_row) == {'classification','service_identity_sha256','tools','seccomp_original_copy_matches','resource_requests_submitted','workspace_admission','provider_order_qualified','full_product_completion'}
            assert tool_row['classification'] == 'NATIVE_FRESH_TOOL_HASH_PARITY_ONLY'
            assert tool_row['service_identity_sha256'] == observations[0]['identity_sha256']
            assert tool_row['seccomp_original_copy_matches'] is True
            assert type(tool_row['resource_requests_submitted']) is int and tool_row['resource_requests_submitted'] == 0
            assert all(tool_row[key] is False for key in ['workspace_admission','provider_order_qualified','full_product_completion'])
            assert set(tool_row['tools']) == {'podman','conmon','runtime','seccomp'}
            for key, row in tool_row['tools'].items():
                assert set(row) == {'fingerprint','raw_bytes','two_fresh_streams_match','wrong_expected_hash_refused'}
                assert row['fingerprint'] == report['managed_provision']['tools'][key]
                assert type(row['raw_bytes']) is int and 0 < row['raw_bytes'] <= (2*1024*1024 if key == 'seccomp' else 128*1024*1024)
                assert row['two_fresh_streams_match'] is True and row['wrong_expected_hash_refused'] is True
            report['native_tool_fingerprint_parity'] = tool_row
            report['tool_fingerprint_parity_fixture_seconds'] = float(tool_durations[0])
            caps['managed_fresh_stream_full_tool_parity_only'] = True
        else:
            with (output / 'server.log').open('wb') as server_log:
                service = subprocess.Popen(['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', *(k+'='+v for k, v in server_env.items()), *server_argv], stdout=server_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic()+10
            while not (temporary / 'podman.sock').exists() and service.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert stat.S_ISSOCK((temporary / 'podman.sock').lstat().st_mode)
            call(['/usr/bin/sudo', '-n', '/usr/bin/chown', str(os.getuid())+':'+str(os.getgid()), temporary / 'podman.sock'])
        report['version'] = json.loads(pod('version', '--format=json').stdout)
        report['info'] = json.loads(pod('info', '--format=json').stdout)
        pod('build', '--pull=never', '--network=none', '--no-cache', '--tag=anv-discovery:'+token, temporary / 'context')
        image_info = json.loads(pod('image', 'inspect', 'anv-discovery:'+token).stdout)[0]
        image = image_info['Id']
        report['image'] = image_info
        if args.work_flow:
            # Old source-free controls keep their minimal original filesystem.
            # The actual Work cases still use the complete Go toolchain image
            # and must prove its real product-owned teardown under all old bounds.
            assert re.fullmatch(r'[0-9a-f]{64}', image)
            (temporary / 'context/WorkDockerfile').write_text('FROM sha256:'+image+'\nCOPY --chmod=0755 work-runtime /\nCOPY --chmod=0755 work-probe /work-probe\nCOPY --chmod=0755 go /opt/go\n')
            pod('build', '--pull=never', '--network=none', '--no-cache', '--file='+str(temporary / 'context/WorkDockerfile'), '--tag=anv-work-fixture:'+token, temporary / 'context')
            work_image_info = json.loads(pod('image', 'inspect', 'anv-work-fixture:'+token).stdout)[0]
            work_image = work_image_info['Id']
            assert re.fullmatch(r'[0-9a-f]{64}', work_image) and work_image != image
            report['work_image'] = work_image_info
            report['separate_source_free_and_full_work_images'] = True
        if args.managed_service:
            # Reserve synthetic names before any typed API mutation. On any
            # failed/ambiguous create the fixture remains failed, even if later
            # administrator cleanup can remove an exact observed owned object.
            lifecycle_pending = True
            lifecycle_name = 'anv-'+token
            lifecycle_volume = 'anv-work-'+token
            names.append(lifecycle_name)
            additional_ownership[lifecycle_name] = ('org.anv.run',token)
            operation_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                                   'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                                   'ANV_PODMAN_OPERATIONS_IMAGE=sha256:'+image,
                                   'ANV_PODMAN_OPERATIONS_TRANSACTION='+token,
                                   profile_test,'-test.run=^TestPodmanAuthenticatedLifecycle$','-test.count=1','-test.v'], timeout=210)
            observations = [json.loads(line.split('ANV_PODMAN_OPERATIONS_OBSERVATION=',1)[1]) for line in operation_test.stdout.decode().splitlines() if line.startswith('ANV_PODMAN_OPERATIONS_OBSERVATION=')]
            assert len(observations) == 1
            operation = observations[0]
            durations = re.findall(r'(?m)^--- PASS: TestPodmanAuthenticatedLifecycle \(([0-9.]+)s\)$', operation_test.stdout.decode())
            assert len(durations) == 1
            report['source_free_lifecycle_fixture_seconds'] = float(durations[0])
            assert operation['transaction'] == token and operation['volume'] == lifecycle_volume
            assert operation['classification'] == 'AUTHENTICATED_SYNTHETIC_API_OBSERVATIONS_ONLY'
            assert set(operation['checks']) == {'typed_image_volume_container_create_and_prestart_policy', 'existing_resources_refused_unchanged', 'changed_resource_expectations_refused_without_pause', 'actual_authenticated_transitions_same_native_process', 'exact_container_then_volume_removal_and_absence', 'finite_input_output_environment_and_bound_agent_exits', 'actual_edit_test_before_after_and_subprocess', 'actual_frozen_archive_and_parent_leaf_hardlink_refusals', 'applicable_manual_patch_and_original_snapshot_retention', 'retained_kernel_session_through_exec_and_frozen_export', 'native_parent_custody_survives_unmount_and_refuses_changes', 'actual_service_bound_v2_intent_storage_and_recovered_work_refusal', 'actual_captured_locator_running_snapshot_and_identity_refusals', 'actual_native_retired_snapshot_after_normal_acknowledged_delete', 'actual_captured_locator_private_storage_and_cleanup_only_reopen', 'actual_api_wrong_label_volume_refused_without_adoption', 'actual_api_mixed_exists_inspect_sequence_remains_unknown', 'actual_api_created_running_paused_exited_and_absence_snapshots'} and all(operation['checks'].values())
            assert set(operation['v2_intent_metadata']) == {'actual_service_and_native_epoch_binding', 'distinct_metadata_transaction', 'active_lease_refused', 'common_v1_reservation_refused', 'changed_epoch_refused', 'v1_authority_refused', 'reopened_intent_cleanup_only', 'no_resource_started_record_published'} and all(operation['v2_intent_metadata'].values())
            assert set(operation['native_locator_metadata']) == {'actual_original_live_capture', 'same_known_cid_parent_and_binding', 'exclusive_private_publication', 'exact_locator_reopened_after_writer_close', 'recovered_work_and_native_ack_refused', 'synthetic_model_prefix_not_provider_order'} and all(operation['native_locator_metadata'].values())
            assert operation['provider_order_qualified'] is False
            api = operation['api_observations']
            assert set(api) == {'unallocated_reference_container', 'derived_volume_before_allocation', 'wrong_label_derived_volume', 'created', 'volume_created', 'running', 'wrong_image', 'wrong_transaction', 'changed_binding_refusals_without_resource_request', 'paused', 'administrator_stop', 'exited', 'volume_after_stop', 'removed_between_reads', 'container_removed', 'volume_after_verified_unmount', 'volume_removed'}
            import base64
            for phase in ['created', 'running', 'paused', 'exited']:
                row = api[phase]
                assert row['presence'] == 'present' and row['state'] == phase
                raw = base64.b64decode(row['inspect_bytes'], validate=True)
                assert hashlib.sha256(raw).hexdigest() == row['inspect_sha256'] and json.loads(raw) == row['inspect']
                assert row['inspect']['Id'] == operation['container'] and row['inspect']['Name'] == 'anv-'+token
                assert row['inspect']['Image'] == image and row['inspect']['State']['Status'] == phase
            for phase in ['volume_created', 'volume_after_stop', 'volume_after_verified_unmount']:
                row = api[phase]
                assert row['presence'] == 'present' and row['inspect']['Name'] == lifecycle_volume
                raw = base64.b64decode(row['inspect_bytes'], validate=True)
                assert hashlib.sha256(raw).hexdigest() == row['inspect_sha256'] and json.loads(raw) == row['inspect']
            for phase in ['unallocated_reference_container', 'derived_volume_before_allocation', 'container_removed', 'volume_removed']:
                row = api[phase]
                assert row['presence'] == 'absent' and row['state'] == ''
                cause = 'no such container' if phase in ['unallocated_reference_container', 'container_removed'] else 'no such volume'
                assert row['absence_schema']['cause'] == cause and row['absence_schema']['response'] == 404
                assert row['absence_schema']['exact_fields'] is True and row['absence_schema']['nonblank_message'] is True
                assert 0 < row['absence_schema']['message_bytes'] <= 4096
            for phase in ['wrong_label_derived_volume', 'wrong_image', 'wrong_transaction', 'removed_between_reads']:
                row = api[phase]
                assert row['presence'] == 'unknown' and row['state'] == '' and 'inspect' not in row and 'absence_schema' not in row
            assert api['wrong_label_derived_volume']['distinct_control_transaction'] is True and api['wrong_label_derived_volume']['create_only_collision_refused'] is True and api['wrong_label_derived_volume']['administrator_exact_cleanup'] is True
            assert api['wrong_label_derived_volume']['observer_submitted_delete'] is False and api['removed_between_reads']['observer_submitted_delete'] is False
            assert api['removed_between_reads']['administrator_acknowledged_delete_between_reads'] is True
            assert [x['wire_status'] for x in api['removed_between_reads']['requests']] == [204, 404]
            assert set(api['changed_binding_refusals_without_resource_request']) == {'service', 'boot', 'root', 'graph'} and all(api['changed_binding_refusals_without_resource_request'].values())
            assert api['administrator_stop'] == {'scope': 'fixture-only', 'method': 'POST', 'resource': 'containers/'+operation['container']+'/stop?timeout=0', 'acknowledged': True, 'controller_data_handles_closed': True}
            cid_exists = 'containers/'+operation['container']+'/exists?external=false'
            cid_inspect = 'containers/'+operation['container']+'/json'
            vol_exists = 'volumes/'+lifecycle_volume+'/exists'
            vol_inspect = 'volumes/'+lifecycle_volume+'/json'
            reference_cid = hashlib.sha256(('ANV-API-UNALLOCATED-REFERENCE-1/'+token).encode()).hexdigest()
            control_tx = hashlib.sha256(('ANV-OBSERVATION-WRONG-LABEL-1/'+token).encode()).hexdigest()[:32]
            required_sequences = {phase: ([cid_exists, cid_inspect, cid_exists], [204, 200, 204]) for phase in ['created', 'running', 'paused', 'exited']}
            required_sequences.update({phase: ([vol_exists, vol_inspect, vol_exists], [204, 200, 204]) for phase in ['volume_created', 'volume_after_stop', 'volume_after_verified_unmount']})
            required_sequences.update({'unallocated_reference_container': (['containers/'+reference_cid+'/exists?external=false'], [404]), 'derived_volume_before_allocation': ([vol_exists], [404]), 'container_removed': ([cid_exists], [404]), 'volume_removed': ([vol_exists], [404]), 'removed_between_reads': ([cid_exists, cid_inspect], [204, 404]), 'wrong_label_derived_volume': (['volumes/anv-work-'+control_tx+'/exists', 'volumes/anv-work-'+control_tx+'/json'], [204, 200])})
            for phase, (resources, statuses) in required_sequences.items():
                requests = api[phase]['requests']
                assert requests is not None and [x['resource'] for x in requests] == resources
                assert [x['status'] for x in requests] == statuses and [x['wire_status'] for x in requests] == statuses
                assert [x['exchange_succeeded'] for x in requests] == ([True, False] if phase == 'removed_between_reads' else [True]*len(requests))
            for phase, row in api.items():
                if phase in ['administrator_stop', 'changed_binding_refusals_without_resource_request']:
                    continue
                assert row['api_snapshot_only'] is True and row['native_custody_claim'] is False and row['cleanup_authority'] is False
                if phase in ['wrong_image', 'wrong_transaction']:
                    assert row['requests'] is None  # Ordinary wrapper negatives, intentionally untraced.
                else:
                    assert phase in required_sequences and row['requests']
                for request in row['requests'] or []:
                    assert request['method'] == 'GET' and request['authenticated_request_dials'] == 1 and request['serialized_request_verified'] is True
                    assert request['content_encoding_values'] == 0
                    if request['wire_status'] in [200, 404]:
                        assert request['json_content_type'] is True and request['content_type_values'] == 1
            retirement = operation['native_retirement']
            assert retirement['locator']['container_id'] == operation['container']
            assert retirement['locator']['init'] == operation['kernel_measurements'][0]['identity']
            assert retirement['locator']['binding']['transaction'] == token
            assert retirement['locator']['binding']['image'] == 'sha256:'+image
            assert retirement['locator']['cgroup_mount_id'] > 0
            assert retirement['running'] == {'init_retired': False, 'domain': 'populated', 'retired_snapshot': False}
            assert retirement['after_normal_acknowledged_delete']['init_retired'] is True
            assert retirement['after_normal_acknowledged_delete']['retired_snapshot'] is True
            assert retirement['after_normal_acknowledged_delete']['domain'] in ['empty', 'absent']
            assert set(retirement['changed_identity_refusals']) == {'boot', 'service', 'profile', 'root', 'mount', 'ancestor', 'leaf'} and all(retirement['changed_identity_refusals'].values())
            assert retirement['action_barrier'] is False and retirement['cleanup_authority'] is False
            assert set(retirement['separate_synthetic_kernel_tree_controls']) == {'separate_synthetic_tree_not_captured_container', 'direct_empty_but_descendant_populated_refused', 'whole_domain_empty_snapshot', 'exact_final_leaf_absence_snapshot', 'replaced_leaf_refused', 'missing_ancestor_refused', 'replaced_ancestor_refused', 'exact_synthetic_tree_cleanup'} and all(retirement['separate_synthetic_kernel_tree_controls'].values())
            custody = operation['retained_custody']
            assert custody['parent_identity'] == custody['parent_identity_after_unmount']
            assert all(custody[k] is True for k in ['changed_parent_mode_refused_permanently', 'closed_session_refused', 'live_data_identity_changed_after_unmount', 'removed_parent_refused'])
            assert operation['exec_unresolved'] is False
            assert len(operation['finite_exec']) == 14 and all(x['terminal_verified'] for x in operation['finite_exec'])
            assert operation['workspace_admission'] is False and operation['unknown_create_retained'] is False
            assert [x['frozen'] for x in operation['kernel_measurements']] == [False,False,True,False,True]
            assert all(len(x['checks']) == 8 and all(x['checks'].values()) for x in operation['kernel_measurements'])
            assert all(x['identity'] == operation['kernel_measurements'][0]['identity'] for x in operation['kernel_measurements'])
            assert re.fullmatch(r'[0-9a-f]{64}',operation['container'])
            assert pod('container','exists',operation['container'],expected=None).returncode == 1
            assert pod('volume','exists',lifecycle_volume,expected=None).returncode == 1
            names.remove(lifecycle_name)
            lifecycle_volume = None
            lifecycle_pending = False
            report['authenticated_source_free_lifecycle'] = operation
            caps['managed_authenticated_source_free_lifecycle'] = True
            # Independent bounded fixture: do not spend the prior lifecycle's
            #180-second context on this additional workflow. Product deadlines
            # and all request/custody/refusal checks stay unchanged.
            forward_pending = True
            # Go's CPU sampler records stacks/function names, not heap/input
            # contents. This dedicated source-free synthetic test has no auth.
            # No profiling server, product instrumentation or timeout change.
            report['forward_cpu_profile'] = {'classification': 'SYNTHETIC_FIXTURE_CPU_SAMPLES_ONLY',
                                             'path': 'forward-cpu.pprof', 'qualification_authority': False,
                                             'deadline_change': False, 'available': False}
            forward_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                                 'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                                 'ANV_PODMAN_OPERATIONS_IMAGE=sha256:'+image,
                                 'ANV_PODMAN_OPERATIONS_TRANSACTION='+token,
                                 profile_test,'-test.run=^TestPodmanJournaledForward$','-test.count=1','-test.v',
                                 '-test.cpuprofile='+str(output/'forward-cpu.pprof')], timeout=210)
            forward_rows = [json.loads(line.split('ANV_PODMAN_FORWARD_PROTOTYPE_OBSERVATION=',1)[1]) for line in forward_test.stdout.decode().splitlines() if line.startswith('ANV_PODMAN_FORWARD_PROTOTYPE_OBSERVATION=')]
            assert len(forward_rows) == 1
            forward = forward_rows[0]
            durations = re.findall(r'(?m)^--- PASS: TestPodmanJournaledForward \(([0-9.]+)s\)$', forward_test.stdout.decode())
            assert len(durations) == 1
            report['forward_prototype_fixture_seconds'] = float(durations[0])
            validate_forward_prototype(forward, image, token, operation['native_retirement']['locator']['binding'])
            report['authenticated_forward_prototype'] = forward
            caps['managed_forward_prototype_basic_order_only'] = True
            forward_pending = False
            faults = []
            fault_seconds = {}
            for scenario in ['sync-before-exec', 'phase-during-ack']:
                # Unknown/failed fault probes retain their dedicated profile,
                # just like the basic producer. No adoption by derived name.
                forward_pending = True
                fault_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                                   'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                                   'ANV_PODMAN_OPERATIONS_IMAGE=sha256:'+image,
                                   'ANV_PODMAN_OPERATIONS_TRANSACTION='+token,
                                   'ANV_PODMAN_PUBLICATION_FAULT='+scenario,
                                   profile_test,'-test.run=^TestPodmanLivePublicationFault$','-test.count=1','-test.v'], timeout=210)
                fault_rows = [json.loads(line.split('ANV_PODMAN_LOCAL_PUBLICATION_OBSERVATION=',1)[1]) for line in fault_test.stdout.decode().splitlines() if line.startswith('ANV_PODMAN_LOCAL_PUBLICATION_OBSERVATION=')]
                assert len(fault_rows) == 1
                durations = re.findall(r'(?m)^--- PASS: TestPodmanLivePublicationFault \(([0-9.]+)s\)$', fault_test.stdout.decode())
                assert len(durations) == 1
                validate_local_publication_fault(fault_rows[0], scenario, image, token, operation['native_retirement']['locator']['binding'])
                faults.append(fault_rows[0])
                fault_seconds[scenario] = float(durations[0])
                forward_pending = False
            report['native_local_publication_faults'] = faults
            report['local_publication_fault_fixture_seconds'] = fault_seconds
            caps['managed_local_publication_two_refusals_only'] = True
            if args.publication_shard:
                # Additional tests never replace any existing baseline gate.
                completed = []
                expected = publication_cases(args.publication_shard)
                for case in expected:
                    forward_pending = True
                    # A checkpoint write failure must retain the profile too.
                    state = publication_checkpoint(report['source_commit'],args.arch,args.publication_shard,completed,case)
                    (output/'publication-checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
                    matrix_test = call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                                        'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                                        'ANV_PODMAN_OPERATIONS_IMAGE=sha256:'+image,
                                        'ANV_PODMAN_OPERATIONS_TRANSACTION='+token,
                                        'ANV_PUBLICATION_MATRIX_CASE='+case,
                                        profile_test,'-test.run=^TestPodmanPublicationMatrix$','-test.count=1','-test.v'],timeout=210)
                    row, seconds = parse_publication_case(matrix_test.stdout,case,image,token,operation['native_retirement']['locator']['binding'])
                    completed.append(row)
                    state = publication_checkpoint(report['source_commit'],args.arch,args.publication_shard,completed,expected[len(completed)] if len(completed)<len(expected) else '')
                    (output/'publication-checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
                    report.setdefault('publication_case_seconds',{})[case] = seconds
                    forward_pending = False
                assert [row['case'] for row in completed] == expected and len(completed) == 8
                report['publication_matrix'] = {'classification':'SCOPED_NATIVE_PUBLICATION_SEAMS_ONLY',
                                                'shard':args.publication_shard,'expected_cases':expected,
                                                'cases':completed,'full_fault_matrix_qualified':False,
                                                'action_barrier':False,'provider_recovery':False,'workspace_admission':False}
                caps['managed_publication_'+args.publication_shard+'_eight_cases_only'] = True
        if args.work_flow and args.work_shard == 'remote-signed':
            # Dedicated new shard: old four-case CLI budgets/cases stay intact.
            work_pending = True
            remote_dir = output/'remote'; remote_dir.mkdir(mode=0o755)
            remote_prelude = output/'remote-native-prelude.log'
            with remote_prelude.open('xb') as native_log:
                native_log.write(operation_test.stdout)
            remote_test = call(['/usr/bin/sudo', '-n', '/usr/bin/env', '-i', 'PATH='+PATH,
                                '/usr/bin/python3', pathlib.Path('harness/remote_worker.py').resolve(),
                                '--binary', managed_binary, '--fixture', temporary/'remote-peer',
                                '--backend', 'podman', '--image', 'sha256:'+work_image,
                                '--probe', '/work-probe', '--output', remote_dir,
                                '--podman-profile', profile, '--podman-url', client[-1].split('--url=',1)[1],
                                '--prelude', remote_prelude], expected=None, timeout=1000)
            assert remote_test.returncode == 0, 'actual remote finite worker failed; dedicated state retained'
            from remote_receipt import verify_files
            remote_report = json.loads((remote_dir/'remote-work.json').read_bytes())
            verify_files(remote_report,remote_dir,report['source_commit'],hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest(),'podman',
                         lambda revision,name:subprocess.check_output(['git','show',revision+':'+name]),remote_test.returncode,subprocess.check_output(['git','rev-parse',report['source_commit']+'^{tree}']).decode().strip())
            report['remote_finite_worker'] = remote_report
            caps['managed_actual_loopback_remote_finite_component_only'] = True
            work_pending = False
        if args.work_flow and args.work_shard != 'remote-signed':
            # This invokes the integrated product normal path and its teardown,
            # not fixture administrator deletion or a new public backend gate.
            work_pending = True
            work_argv = ['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,
                              'ANV_PODMAN_SERVICE_PROFILE='+str(profile),
                              'ANV_PODMAN_WORK_IMAGE=sha256:'+work_image,
                              'ANV_PODMAN_WORK_CLI='+str(managed_binary),
                              'ANV_PODMAN_WORK_SHARD='+args.work_shard]
            is_pty = args.work_shard.startswith('pty-')
            is_pty_rejected = args.work_shard in ['pty-legacy-rejected','pty-signed-rejected']
            is_finite_cancel = args.work_shard in ['finite-legacy-cancel','finite-signed-cancel']
            is_finite_authority = args.work_shard in ['cli-legacy-authority','cli-signed-authority']
            is_finite_rejected = args.work_shard in ['cli-legacy-rejected','cli-signed-rejected']
            is_finite_owner = args.work_shard in ['cli-legacy','cli-signed'] or is_finite_authority
            is_authority = args.work_shard.endswith('-authority')
            pty_modes = ['rejected-125','rejected-130','rejected-255'] if is_pty_rejected else (['plan-change', 'signer-change'] if args.work_shard in ['pty-signed-authority','cli-signed-authority'] else ['plan-change']) if is_authority else ['full','stream-failure']
            pty_count = len(pty_modes)
            if is_pty:
                work_argv += ['/usr/bin/python3',pathlib.Path('harness/podman_work_pty.py').resolve(),profile_test]
            elif is_finite_cancel:
                work_argv += ['/usr/bin/python3',pathlib.Path('harness/podman_work_finite_cancel.py').resolve(),profile_test]
            else:
                work_argv += [profile_test,'-test.run=^TestPodmanWorkNormalNative$','-test.count=1','-test.v']
            work_test = call(work_argv, expected=None, timeout=1000)
            assert 0 < len(work_test.stdout) <= 2<<20, 'finite Work complete output bound'
            with (output/'work-normal.log').open('xb') as complete_log:
                complete_log.write(work_test.stdout)
            report['work_normal_log'] = {'path':'work-normal.log','size_bytes':len(work_test.stdout),
                                         'sha256':hashlib.sha256(work_test.stdout).hexdigest()}

            if is_finite_cancel:
                finite=json.loads(work_test.stdout)
                report['retained_finite_work_refusal']=finite
                assert work_test.returncode==0
                row=validate_finite_cancel_report(finite,args.work_shard,hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest())
                assert finite['work_observation']['image']=='sha256:'+work_image
                assert service is not None and service.poll() is None and managed_root is not None
                call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,managed_binary,'podman-service-check',profile])
                caps['managed_finite_owner_sigterm_retention_only']=True
                report['retained_refusal_pass']=True
                report['retained_profile']=str(profile)
                report['retained_runtime_state']=row['runtime_state']
                report['retention_scope']='One actual finite owner SIGTERM refusal; private profile/service/state/resources retained, no result/patch/cleanup or public/full-cancel qualification'
                return
            if retain_cancel_fixture:
                terminal = json.loads(work_test.stdout)
                is_hangup=args.work_shard.endswith('-hangup')
                expected_action='owner-hangup' if is_hangup else 'owner-detach' if args.work_shard.endswith('-detach') else 'owner-sigterm'
                report['retained_work_refusal'] = terminal
                assert work_test.returncode==0 and terminal['retained_refusal_pass'] is True and terminal['qualification_pass'] is False
                assert terminal['classification']=='ACTUAL_NATIVE_PODMAN_OWNER_CANCEL_RETAINED_REFUSAL_ONLY' and terminal['shard']==args.work_shard and type(terminal['uid']) is int and terminal['uid']==0
                assert all(terminal[k] is False for k in ['public_work_admitted','active_cancellation_cleanup_qualified','full_product_completion'])
                assert terminal['driver_sha256']==hashlib.sha256(pathlib.Path('harness/podman_work_pty.py').read_bytes()).hexdigest()
                assert len(terminal['case_reports'])==len(terminal['interactions'])==1
                case=terminal['case_reports'][0]
                assert case['retained_refusal_pass'] is True and case['qualification_pass'] is False and case['terminal_eof'] is (not is_hangup) and case['owner_stderr_eof'] is True
                assert case['original_termios_restored_before_fixture_cleanup'] is (not is_hangup) and terminal['original_termios_restored_before_fixture_cleanup'] is (not is_hangup) and not case.get('fixture_forced_kill',False)
                if is_hangup:
                    assert case['terminal_closed_by_owner_action'] is True and case['terminal_capture_complete'] is False and case['terminal_restoration_observation']=='unavailable-after-actual-hangup' and case['captured_prefix_has_no_owner_result_text'] is True
                    assert 'owner_result_text_withheld' not in case and terminal['interactions'][0]['terminal_master_closed_after_ack'] is True and terminal['interactions'][0]['terminal_unavailable_after_hangup'] is True
                else:
                    assert case['owner_result_text_withheld'] is True
                data=base64.b64decode(case['terminal_base64'],validate=True)
                owner=base64.b64decode(case['owner_stderr_base64'],validate=True)
                assert len(data)+len(owner)<=1<<20 and hashlib.sha256(data).hexdigest()==case['terminal_sha256'] and hashlib.sha256(owner).hexdigest()==case['owner_stderr_sha256']
                assert terminal['terminal_base64']==case['terminal_base64'] and terminal['owner_stderr_base64']==case['owner_stderr_base64']
                assert ('ANV_REVIEWED_ARCH='+args.arch).encode() in terminal_complete_lines(data)
                assert b'ANV_REVIEWED_READY' in terminal_complete_lines(data) and b'ANV_REVIEWED_SIZE=24,80' in terminal_complete_lines(data)
                assert b'ANV_REVIEWED_DONE' not in terminal_complete_lines(data) and b'ANV_REVIEWED_TTY_SUBPROCESS' not in terminal_complete_lines(data)
                for marker in [b'PTY session completed;',b'PTY session ended;',b'reviewed patch exported',b'agent exit status']:
                    assert marker not in data
                assert b'synthetic-project-value' not in data
                prefix=b'ANV_PODMAN_WORK_NORMAL_OBSERVATION='
                protected=[json.loads(line[len(prefix):]) for line in owner.splitlines() if line.startswith(prefix)]
                assert len(protected)==1 and protected[0]==terminal['work_observation'] and prefix not in data
                work=protected[0]
                assert work['retained_refusal_pass'] is True and work['qualification_pass'] is False and work['classification']==terminal['classification'] and work['shard']==args.work_shard and work['image']=='sha256:'+work_image
                assert work['owner_cli_used'] is True and work['owner_cli_sha256']==hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest()
                assert type(work['expected_case_count']) is int and work['expected_case_count']==1 and len(work['cases'])==1 and type(work['uid']) is int and work['uid']==0
                assert all(work[k] is False for k in ['public_work_admitted','pty_qualified','active_cancellation_cleanup_qualified','full_product_completion'])
                row=work['cases'][0]
                assert type(row['projected']) is bool and row['projected'] is args.work_shard.startswith('pty-signed')
                assert row['case']==str(row['projected']).lower()+'-'+expected_action and row['mode']==expected_action and row['error'] is False
                assert type(row['owner_cli_exit_code']) is int and type(row['exit_code']) is int and row['owner_cli_exit_code']==row['exit_code']==1 and row['exit_code_role']=='owner-refusal-not-guest-status'
                assert all(row[k] is True for k in ['success','source_retained','owner_refusal','patch_withheld','native_original_identity_snapshot','exact_resource_sets_retained','cleanup_only_recovery_ineligible','journal_identity_and_bytes_unchanged']) and row['cleanup_completed'] is False
                assert 'manual_patch_tree_verified' not in row and 'patch_sha256' not in row
                signal=row['signal_receipt']
                assert all(signal[k] is True for k in ['control_accepted','child_live_before_control','joined_without_force','owner_stderr_eof']) and signal['control_action']==row['mode']
                if row['mode']=='owner-hangup':
                    assert signal['signal_dispatched'] is False and signal['child_live_before_signal'] is False
                elif row['mode']=='owner-detach':
                    assert signal['signal_dispatched'] is False and signal['child_live_before_signal'] is False and type(terminal['interactions'][0]['detach_input_bytes_written']) is int and terminal['interactions'][0]['detach_input_bytes_written']==2
                else:
                    assert signal['signal_dispatched'] is True and signal['child_live_before_signal'] is True
                assert signal['control_identity']==terminal['interactions'][0]['control_identity'] and terminal['interactions'][0]['control_acknowledged']==row['mode']
                assert owner.splitlines().count(('ANV_PODMAN_PTY_CONTROL_ACK='+row['mode']).encode())==1
                diagnostic=base64.b64decode(row['owner_cli_stderr'],validate=True)
                assert hashlib.sha256(diagnostic).hexdigest()==row['owner_cli_stderr_sha256'] and len(diagnostic)<=8192 and diagnostic.count(b'\n')==1
                if row['mode']=='owner-detach':
                    assert b'TTY owner requested detach' in diagnostic
                assert diagnostic.startswith(b'ANV: guard refused:') and diagnostic.endswith(('; Podman transaction '+row['transaction']+' returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n').encode())
                assert row['guest_exec_running_snapshot'] is (not row['guest_exec_terminal_snapshot']) and type(row['guest_exec_running_snapshot']) is bool and type(row['guest_exec_terminal_snapshot']) is bool
                retained=case['retained_prefix_after_checker_exit']
                assert retained['complete_exact_namespace_after_checker_exit'] is True and retained['poison_present'] is False and [r['raw_base64'] for r in retained['records']]==row['records']
                assert retained['observed_record_names']==[row['transaction']+'.podman-v2.'+f'{i:03d}.json' for i in range(len(row['records']))]
                records=[json.loads(base64.b64decode(raw,validate=True)) for raw in row['records']]
                assert [r['sequence'] for r in records]==list(range(len(records))) and records[2]['kind']=='provider-work-begin'
                assert not any(r['kind'] in ['work-seal','container-remove-begin','container-remove-ack','done'] for r in records)
                agent=next(r for r in reversed(records) if r['kind']=='exec-create-ack')
                assert agent['execution_id']==row['agent_exec_id'] and not any(r['kind']=='exec-terminal-ack' for r in records[agent['sequence']+1:])
                assert records[0]['intent']==row['intent'] and row['intent']['binding']==row['binding'] and row['binding']['transaction']==row['transaction']
                assert row['volume']=='anv-work-'+row['transaction'] and row['recovery_refusal']=='guard refused: Podman recovery requires an unspent complete cleanup seal'
                assert service is not None and service.poll() is None and managed_root is not None
                call(['/usr/bin/sudo','-n','/usr/bin/env','-i','PATH='+PATH,managed_binary,'podman-service-check',profile])
                report['retained_refusal_pass']=True
                report['retained_profile']=str(profile)
                report['retained_runtime_state']=row['runtime_state']
                report['retention_scope']='One actual owner signal/detach refusal; private fixture/profile/service/resources deliberately retained, not completed cleanup or public/full-cancel qualification'
                return # finally writes the separate result without later allocations or teardown
            if is_pty:
                terminal = json.loads(work_test.stdout)
                report['interactive_work_terminal'] = terminal
                expected_work_classification = PTY_REJECTED_CLASSIFICATION if is_pty_rejected else 'ACTUAL_NATIVE_PODMAN_POSTRUN_AUTHORITY_REFUSAL_COMPONENT_ONLY' if is_authority else 'ACTUAL_NATIVE_PODMAN_INTERACTIVE_NORMAL_COMPONENT_ONLY'
                assert terminal['classification']==expected_work_classification
                assert terminal['qualification_pass'] is True and terminal['shard']==args.work_shard and type(terminal['uid']) is int and terminal['uid']==0
                assert all(terminal[key] is False for key in ['public_work_admitted','active_cancellation_cleanup_qualified','full_product_completion'])
                assert terminal['original_termios_restored_before_fixture_cleanup'] is True
                assert terminal['driver_sha256']==hashlib.sha256(pathlib.Path('harness/podman_work_pty.py').read_bytes()).hexdigest()
                terminal_data = base64.b64decode(terminal['terminal_base64'],validate=True)
                owner_data = base64.b64decode(terminal['owner_stderr_base64'],validate=True)
                assert len(terminal_data)+len(owner_data)<=1<<20
                assert hashlib.sha256(terminal_data).hexdigest()==terminal['terminal_sha256'] and hashlib.sha256(owner_data).hexdigest()==terminal['owner_stderr_sha256']
                assert ('ANV_REVIEWED_ARCH='+args.arch).encode() in terminal_complete_lines(terminal_data)
                assert b'ANV_REVIEWED_TTY_STDERR' in terminal_complete_lines(terminal_data) and b'ANV_REVIEWED_TTY_STDERR' not in owner_data
                prefix = b'ANV_PODMAN_WORK_NORMAL_OBSERVATION='
                protected = [json.loads(line[len(prefix):]) for line in owner_data.splitlines() if line.startswith(prefix)]
                assert terminal['independent_owner_cases'] is True and len(protected)==pty_count and prefix not in terminal_data
                assert len(terminal['case_reports'])==pty_count and all(c['qualification_pass'] is True and c['terminal_eof'] is True and c['owner_stderr_eof'] is True for c in terminal['case_reports'])
                assert b''.join(base64.b64decode(c['owner_stderr_base64'],validate=True) for c in terminal['case_reports'])==owner_data
                rows = [terminal['work_observation']]
                combined = dict(protected[0])
                combined['cases'] = [r for observation in protected for r in observation['cases']]
                combined['expected_case_count'] = pty_count
                assert combined==rows[0]
                for observation in protected:
                    assert observation['qualification_pass'] is True and observation['expected_case_count']==1 and len(observation['cases'])==1
                    assert all(observation[k]==rows[0][k] for k in observation if k not in ['cases','expected_case_count'])
                assert '--- PASS: TestPodmanWorkNormalNative (' in terminal_data.decode() and '--- SKIP:' not in terminal_data.decode()
            else:
                rows = [json.loads(line.split('ANV_PODMAN_WORK_NORMAL_OBSERVATION=',1)[1]) for line in work_test.stdout.decode().splitlines() if line.startswith('ANV_PODMAN_WORK_NORMAL_OBSERVATION=')]
            assert len(rows)==1
            work = rows[0]
            report['integrated_finite_work'] = work
            assert work_test.returncode==0 and work['qualification_pass'] is True and work['unspent_seal_cleanup_only_recovery'] is (args.work_shard=='recovery') and type(work['uid']) is int and work['uid']==0 and work['image']=='sha256:'+work_image
            assert work['shard']==args.work_shard and type(work['expected_case_count']) is int and work['expected_case_count']==(0 if args.work_shard=='recovery' else pty_count if is_pty or is_finite_authority else 3 if is_finite_rejected else 4)
            if args.work_shard=='legacy':
                validate_capability(work['source_free_owner_capability'],'sha256:'+work_image,hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest())
            if args.work_shard=='recovery':
                validate_recovery_cases(work,'sha256:'+work_image,hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest())
            assert work['classification']==(expected_work_classification if is_pty else REJECTED_CLASSIFICATION if is_finite_rejected else 'ACTUAL_NATIVE_PODMAN_FINITE_OWNER_AUTHORITY_REFUSAL_COMPONENT_ONLY' if is_finite_authority else 'ACTUAL_NATIVE_PODMAN_FINITE_OWNER_NORMAL_COMPONENT_ONLY' if is_finite_owner else 'ACTUAL_NATIVE_PODMAN_FINITE_NORMAL_WORK_COMPONENT_ONLY')
            if not is_pty:
                assert work['finite_owner_cli_used'] is (is_finite_owner or is_finite_rejected) and work['finite_owner_cli_sha256']==hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest()
            if is_finite_rejected:
                assert work['rejected_result_cleanup_only'] is True
            if is_finite_authority:
                assert work['postrun_authority_refusal_only'] is True
            if is_pty:
                assert work['interactive_normal_only'] is (not is_authority and not is_pty_rejected)
                if is_pty_rejected:
                    assert work['rejected_result_cleanup_only'] is True and terminal['rejected_result_cleanup_only'] is True
                assert work['postrun_authority_refusal_only'] is is_authority
                assert work['owner_cli_used'] is True and work['owner_cli_sha256']==hashlib.sha256(pathlib.Path(managed_binary).read_bytes()).hexdigest()
            assert all(work[key] is False for key in ['public_work_admitted','pty_qualified','active_cancellation_cleanup_qualified','full_product_completion'])
            expected = [(projected,mode) for projected in ([] if args.work_shard=='recovery' else [args.work_shard in ['signed','cli-signed','cli-signed-rejected','cli-signed-authority','pty-signed','pty-signed-rejected','pty-signed-authority']]) for mode in (pty_modes if is_pty or is_finite_authority else ['rejected-125','rejected-130','rejected-255'] if is_finite_rejected else ['full','stream-failure','all-deleted','noop'])]
            assert [(row['projected'],row['mode']) for row in work['cases']]==expected
            if is_pty:
                assert [row['case'] for row in terminal['interactions']]==[str(projected).lower()+'-'+mode for projected,mode in expected]
                assert all(row['restored_before_fixture_cleanup'] is True and row['stage']=='finish' and type(row['queries']) is int and 1<=row['queries']<=82 for row in terminal['interactions'])
                end = 0
                for interaction in terminal['interactions']:
                    assert type(interaction['offset']) is int and type(interaction['end_offset']) is int and interaction['offset']==end and end<interaction['end_offset']<=len(terminal_data)
                    assert hashlib.sha256(terminal_data[end:interaction['end_offset']]).hexdigest()==interaction['terminal_sha256']
                    end = interaction['end_offset']
                assert end==len(terminal_data)
            for row in work['cases']:
                assert type(row['projected']) is bool and row['case']==str(row['projected']).lower()+'-'+row['mode']
                assert all(row[key] is True for key in ['success','source_retained','exact_resource_sets_restored'])
                if is_finite_rejected:
                    validate_rejected_row(row,work['image'])
                elif is_pty_rejected:
                    validate_pty_rejected_row(row,work['image'])
                elif is_authority:
                    assert row['owner_authority_refused'] is True and row['patch_withheld'] is True
                    assert row['exit_code_role']=='owner-refusal-not-guest-status' and 'manual_patch_tree_verified' not in row and 'patch_sha256' not in row
                else:
                    assert row['manual_patch_tree_verified'] is True
                assert row['error'] is False and type(row['exit_code']) is int and row['exit_code']==(1 if is_authority or is_finite_rejected or is_pty_rejected else 7 if row['mode']=='stream-failure' else 0)
                if is_finite_owner:
                    finite=row['finite_owner_cli']
                    assert finite['runtime_state']==row['runtime_state']
                    assert type(finite['owner_cli_exit_code']) is int and finite['owner_cli_exit_code']==(1 if is_finite_authority or row['mode']=='stream-failure' else 0)
                    if is_finite_authority:
                        assert 'verified_guest_exit_code' not in finite and type(finite['expected_guest_exit_code']) is int and finite['expected_guest_exit_code']==0
                    else:
                        assert type(finite['verified_guest_exit_code']) is int and finite['verified_guest_exit_code']==row['exit_code']
                    assert all(finite[key] is True for key in ['guest_empty_stdin_eof','owner_stdin_writer_held_open','source_retained','complete_done_journal','exact_resource_sets_restored'])
                    if is_finite_authority:
                        assert row['native_arch']==args.arch
                        validate_finite_authority_row(row)
                    else:
                        assert finite['patch_sha256']==row['patch_sha256']
                    assert type(finite['captured_stdout']) is str and type(finite['captured_stderr']) is str and len(finite['captured_stdout'])+len(finite['captured_stderr'])<=(1<<20)*4//3+8
                    captured_out=base64.b64decode(finite['captured_stdout'],validate=True)
                    captured_err=base64.b64decode(finite['captured_stderr'],validate=True)
                    assert len(captured_out)+len(captured_err)<=1<<20
                    assert hashlib.sha256(captured_out).hexdigest()==finite['captured_stdout_sha256'] and hashlib.sha256(captured_err).hexdigest()==finite['captured_stderr_sha256']
                    assert captured_err==b'ANV_REVIEWED_FINITE_STDERR\n'+(b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n' if is_finite_authority else b'')
                    if not is_finite_authority:
                        footer=f"reviewed patch exported (agent exit status {finite['verified_guest_exit_code']}; text-100644 convention; original modes unverified)".encode()
                        assert captured_out.endswith(footer+b'\n') and captured_out.splitlines().count(footer)==1
                    assert captured_out.splitlines().count(b'ANV_REVIEWED_FINITE_STDIN_EOF')==1 and captured_out.splitlines().count(b'ANV_REVIEWED_DONE')==1
                    assert all(value not in captured_out+captured_err for value in [b'synthetic-project-value',b'synthetic-host-only'])
                    finite_records=[json.loads(base64.b64decode(raw,validate=True)) for raw in finite['records']]
                    assert [r['sequence'] for r in finite_records]==list(range(len(finite_records))) and finite_records[2]['kind']=='provider-work-begin'
                    finite_binding=finite_records[0]['intent']['binding']
                    assert type(finite['transaction']) is str and len(finite['transaction'])==32 and all(c in '0123456789abcdef' for c in finite['transaction']) and finite['transaction']==row['transaction']
                    assert finite_binding['transaction']==finite['transaction'] and finite_binding['image']==work['image'] and finite['records']==row['records']
                    assert not any(r['kind'].startswith('exec-resize-') for r in finite_records)
                    assert [r['kind'] for r in finite_records[-8:]]==['work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
                if is_pty and not is_pty_rejected:
                    assert type(row['owner_cli_exit_code']) is int and row['owner_cli_exit_code']==row['exit_code'] and row['owner_cli_stderr_sha256']==hashlib.sha256(b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n' if is_authority else b'').hexdigest()
                records = [json.loads(base64.b64decode(raw,validate=True)) for raw in row['records']]
                assert [r['sequence'] for r in records]==list(range(len(records)))
                assert records[2]['kind']=='provider-work-begin'
                if is_pty:
                    controls = [r for r in records if r['kind'].startswith('exec-resize-')]
                    assert 4<=len(controls)<=32 and len(controls)%2==0
                    agent = [r for r in records if r['kind']=='exec-create-ack'][-1]
                    start = next(r['sequence'] for r in records if r['kind']=='exec-start-begin' and r['sequence']>agent['sequence'])
                    stopped = next(r['sequence'] for r in records if r['kind']=='exec-terminal-ack' and r['sequence']>start)
                    for before,after in zip(controls[::2],controls[1::2]):
                        assert before['kind']=='exec-resize-begin' and after['kind']=='exec-resize-ack' and before['execution_id']==after['execution_id']==agent['execution_id'] and after['sequence']==before['sequence']+1
                        assert start<before['sequence']<after['sequence']<stopped
                assert [r['kind'] for r in records[-8:]]==['work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
            if not is_pty:
                assert '--- PASS: TestPodmanWorkNormalNative (' in work_test.stdout.decode() and '--- SKIP:' not in work_test.stdout.decode()
            if is_pty and not is_authority and not is_pty_rejected:
                for case, mode in zip(terminal['case_reports'], pty_modes):
                    assert case['owner_verified_status_footer_observed'] is True
                    code = 7 if mode=='stream-failure' else 0
                    footer = f'PTY session completed; reviewed patch exported (verified agent exit status {code}; text-100644 convention; original modes unverified)'.encode()
                    case_terminal = base64.b64decode(case['terminal_base64'],validate=True)
                    assert terminal_complete_lines(case_terminal).count(footer)==1
            if is_pty_rejected:
                for case in terminal['case_reports']:
                    assert case['owner_result_text_withheld'] is True and case['rejected_result_cleanup_only'] is True
                for marker in [b'PTY session completed;', b'PTY session ended;', b'reviewed patch exported', b'verified agent exit status', b'agent exit status']:
                    assert marker not in terminal_data
            if is_pty and is_authority:
                for case in terminal['case_reports']:
                    assert case['owner_result_text_withheld'] is True
                for marker in [b'PTY session completed;', b'PTY session ended;', b'reviewed patch exported', b'verified agent exit status', b'agent exit status']:
                    assert marker not in terminal_data
                for interaction, mode, row in zip(terminal['interactions'], pty_modes, work['cases']):
                    mutation = interaction['authority_mutation']
                    assert mutation['mode']==mode and mutation['synced'] is True
                    assert re.fullmatch(r'unix:[0-9]+:[0-9]+',mutation['identity'])
                    assert all(re.fullmatch(r'[0-9a-f]{64}',mutation[k]) for k in ['before_sha256','after_sha256']) and mutation['before_sha256']!=mutation['after_sha256']
                    assert row['authority_before_sha256']==mutation['before_sha256'] and row['authority_after_sha256']==mutation['after_sha256']
            caps[('integrated_pty_rejected_result_cleanup_' if is_pty_rejected else 'integrated_rejected_result_cleanup_' if is_finite_rejected else 'integrated_postrun_authority_refusal_' if is_authority else 'integrated_finite_normal_work_')+args.work_shard+'_shard_only'] = True
            work_pending = False
        server_socket = socket.socket()
        server_socket.bind(('127.0.0.1', 0))
        server_socket.listen()
        target = '127.0.0.1:'+str(server_socket.getsockname()[1])
        def serve():
            try:
                while True:
                    connection, _ = server_socket.accept()
                    connection.close()
            except OSError:
                return
        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()
        control = create(['--network=host', '--user=65534:65534', '--env=ANV_SYNTHETIC_LEAK=synthetic-only', '--entrypoint=/probe', image, 'facts', target])
        control_facts = json.loads(pod('start', '--attach', control).stdout)
        report['control_facts'] = control_facts
        caps['positive_root_write_and_network'] = control_facts['root_writable'] and control_facts['control_server_reachable']
        guarded = strict(image, command_args=['facts', target])
        report['guard_inspect'] = inspect(guarded)
        guarded_facts = json.loads(pod('start', '--attach', guarded).stdout)
        report['guard_facts'] = guarded_facts
        caps['actual_uid_caps_nnp_seccomp'] = kernel(guarded_facts)
        caps['actual_private_namespaces'] = all(guarded_facts['namespaces'][n] != os.readlink('/proc/self/ns/'+n) for n in ['pid', 'mnt', 'net', 'uts', 'ipc', 'cgroup'])
        caps['actual_resources'] = guarded_facts['limits'] == {'memory.max': '268435456', 'pids.max': '64', 'cpu.max': '100000 100000'}
        caps['root_readonly_network_none_clean_env'] = not guarded_facts['root_writable'] and not guarded_facts['control_server_reachable'] and guarded_facts['env'] == ['HOME=/', 'HOSTNAME=anv', 'PATH='+PATH]
        volume = 'anv-discovery-'+token
        pod('volume', 'create', '--driver=local', '--label=org.anv.discovery='+token, '--opt=type=tmpfs', '--opt=device=tmpfs', '--opt=o='+TMPFS, volume)
        report['volume_inspect'] = json.loads(pod('volume', 'inspect', volume).stdout)
        writer = strict(image, command_args=['hold'], mount=volume+':/work:rw,nocopy')
        report['writer_inspect'] = inspect(writer)
        pod('start', writer)
        wf = json.loads(pod('exec', '--user=65534:65534', writer, '/probe', 'facts', target).stdout)
        report['workspace_facts'] = wf
        caps['private_bounded_memory_workspace'] = kernel(wf) and wf['work_writable'] and wf['work_fs_type'] == 0x01021994 and wf['work_fs_bytes'] == 134217728
        if args.managed_service:
            native_running = host_kernel(writer,'running')
            # The exact same volume is used only by this tracked public sleep
            # control, then removed before freezing/exporting the writer.
            permissive = create(['--network=host','--user=65534:65534','--volume='+volume+':/work:rw,nocopy','--entrypoint=/bin/sleep',image,'3600'])
            pod('start',permissive)
            host_kernel(permissive,'permissive')
            pod('rm','--force',permissive)
            # This control is intentionally removed before writer freeze. Only
            # a documented absent result for its exact immutable CID retires
            # its tracked name; transport/engine errors still retain cleanup.
            pod('container','exists',permissive,expected=1)
            names.remove(container_names[permissive])
            host_kernel(writer,'observer-namespace',observer_namespace=True)
        pod('pause', writer)
        caps['freezer_preflight'] = inspect(writer)['State']['Paused'] is True
        if args.managed_service:
            native_frozen = host_kernel(writer,'frozen')
            assert native_running['measurement']['identity'] == native_frozen['measurement']['identity']
            # Mount defaults remain700 while the actual root inode is changed;
            # the product must reject this metadata fault without reading data.
            data_root = profile/'graph/volumes'/volume/'_data'
            call(['/usr/bin/sudo','-n','/usr/bin/chmod','0755',data_root])
            try:
                host_kernel(writer,'volume-mode')
            finally:
                call(['/usr/bin/sudo','-n','/usr/bin/chmod','0700',data_root])
        pod('unpause', writer)
        if args.managed_service:
            native_unfrozen = host_kernel(writer,'running')
            assert native_unfrozen['measurement']['identity'] == native_running['measurement']['identity']
            caps['host_trusted_kernel_pid_resource_freezer_binding'] = True
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w') as archive:
            data = b'synthetic selected text\n'
            entry = tarfile.TarInfo('picked.txt'); entry.size = len(data); entry.uid = entry.gid = 65534; entry.mode = 0o600
            archive.addfile(entry, io.BytesIO(data))
        pod('exec', '--interactive', '--user=65534:65534', writer, '/bin/tar', '-x', '-f', '-', '-C', '/work', stdin=buf.getvalue())
        pod('exec', '--user=65534:65534', writer, '/probe', 'edit')
        pod('pause', writer)
        if args.managed_service:
            final_kernel = host_kernel(writer,'frozen')
            assert final_kernel['measurement']['identity'] == native_running['measurement']['identity']
        before = frozen_file(writer, 'counter')
        copied = frozen_file(writer, 'picked.txt')
        after = frozen_file(writer, 'counter')
        report['direct_frozen_copy_verified'] = before is not None and before == after and copied == b'synthetic edited text\nsubprocess verified\n' and inspect(writer)['State']['Paused'] is True
        reader = strict(image, entry='/bin/sleep', command_args=['3600'], mount=volume+':/work:ro,nocopy')
        ri = inspect(reader)
        report['reader_inspect'] = ri
        pod('start', reader)
        rf = json.loads(pod('exec', '--user=65534:65534', reader, '/probe', 'facts', target).stdout)
        report['reader_facts'] = rf
        caps['readonly_peer_policy'] = kernel(rf) and not rf['work_writable'] and not rf['root_writable'] and len(ri['Mounts']) == 1 and ri['Mounts'][0]['Type'] == 'volume' and ri['Mounts'][0]['Name'] == volume and ri['Mounts'][0]['RW'] is False
        def exported(name):
            p = pod('exec', '--user=65534:65534', reader, '/bin/tar', '-c', '-f', '-', '-C', '/work', name)
            with tarfile.open(fileobj=io.BytesIO(p.stdout), mode='r:') as archive:
                entries = archive.getmembers()
                assert len(entries) == 1 and entries[0].name == name and entries[0].isfile() and entries[0].size <= 4096
                return archive.extractfile(entries[0]).read()
        a = exported('counter'); data = exported('picked.txt'); b = exported('counter')
        caps['frozen_export_via_readonly_peer'] = a == b and data == b'synthetic edited text\nsubprocess verified\n' and inspect(writer)['State']['Paused'] is True
        # Validate this job's actual Podman schema with the future adapter's
        # parser. This is still discovery: no production selector/setup exists.
        capture = output / 'profile-input.json'
        profile_input = {k: report[k] for k in ['version', 'guard_inspect', 'writer_inspect', 'reader_inspect', 'volume_inspect']}
        profile_input['profile_expectations'] = {'label': 'org.anv.discovery', 'transaction': token,
                                                'image': image, 'runtime': runtime_exe,
                                                'containers': {'guard_inspect': guarded, 'writer_inspect': writer, 'reader_inspect': reader},
                                                'volume': volume, 'mountpoint': str((managed_root / 'profile/graph/volumes' if managed_root else temporary / 'graph/volumes') / volume / '_data')}
        capture.write_text(json.dumps(profile_input))
        call([profile_test, '-test.run=^TestPodmanDiscoveryProfile$', '-test.count=1'],
             custom_env=dict(build_env, ANV_PODMAN_DISCOVERY_CAPTURE=str(capture)))
        caps['actual_podman_metadata_profile'] = True
    except Exception as error:
        report['error'] = str(error)
    finally:
        if 'forward_cpu_profile' in report:
            try:
                profile_output = output / 'forward-cpu.pprof'
                profile_fd = os.open(profile_output, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    if not stat.S_ISREG(os.fstat(profile_fd).st_mode):
                        raise ValueError('profile is not a regular file')
                    with os.fdopen(profile_fd, 'rb', closefd=False) as profile_stream:
                        profile_bytes = profile_stream.read(4*1024*1024+1)
                finally:
                    # The raw descriptor stays ours even if fdopen refuses.
                    os.close(profile_fd)
                if not 0 < len(profile_bytes) <= 4*1024*1024:
                    raise ValueError('profile byte bound')
                report['forward_cpu_profile'].update(available=True, size_bytes=len(profile_bytes),
                                                     sha256=hashlib.sha256(profile_bytes).hexdigest())
            except (OSError, ValueError) as profile_error:
                # Optional diagnostics must never prevent pending retention,
                # existing teardown or publication of the actual failed report.
                report['forward_cpu_profile']['diagnostic_error_type'] = type(profile_error).__name__
        if work_pending:
            cleanup_ok = False
            report.setdefault('cleanup_errors', []).append('integrated finite Work failed or unresolved; exact dedicated profile retained, no work transaction adoption or fixture teardown substitution')
        if forward_pending:
            # Neither a failed producer nor its incomplete trace authorizes
            # reconciling forward resources by name or deleting their profile.
            cleanup_ok = False
            report.setdefault('cleanup_errors', []).append('forward/publication probe unresolved or failed; exact dedicated profile retained, no forward resource adoption/cleanup')
        if lifecycle_pending:
            # A timed-out create can commit after an absence probe. Later
            # best-effort administrator cleanup cannot settle that original
            # request; preserve the exact private fixture and fail qualification.
            cleanup_ok = False
            report.setdefault('cleanup_errors', []).append('source-free lifecycle unresolved or failed; original mutation completion not established, exact fixture retained')
        if args.managed_service and managed_root and 'error' in report:
            # Only metadata/names in this new fixture's generated role dirs;
            # no source, credentials or file contents are collected.
            code = 'import json,os,pathlib,sys;p=pathlib.Path(sys.argv[1]);out={}\nfor n in ["home","hooks","engine-run","graph","run","libpod-tmp","rpmdb"]:\n try:\n  q=p/n;s=q.lstat();out[n]={"uid":s.st_uid,"mode":oct(s.st_mode),"identity":"unix:%d:%d"%(s.st_dev,s.st_ino),"entries":[x.name for x in list(q.iterdir())[:20]]}\n except OSError as e:out[n]={"error_type":type(e).__name__}\nprint(json.dumps(out))'
            diagnostic = call(['/usr/bin/sudo','-n','/usr/bin/python3','-c',code,managed_root/'profile'],expected=None)
            if diagnostic.returncode == 0:
                report['managed_failed_role_metadata'] = json.loads(diagnostic.stdout)
        if service is not None and service.poll() is not None and (names or volume):
            cleanup_ok = False
            report.setdefault('cleanup_errors', []).append('service exited before tracked resources could be reconciled; fixture retained')
        if not retain_cancel_fixture and service is not None and service.poll() is None:
            for name in reversed(names):
                try:
                    p = pod('inspect', name, expected=None)
                    if p.returncode:
                        assert b'no such container' in p.stderr.lower() or b'no container with name or id' in p.stderr.lower(), 'cannot establish container absence'
                        continue
                    entry = json.loads(p.stdout)[0]
                    label, transaction = additional_ownership.get(name, ('org.anv.discovery',token))
                    assert entry['Config']['Labels'][label] == transaction
                    cid = entry['Id']
                    assert len(cid) == 64 and all(c in '0123456789abcdef' for c in cid)
                    if entry['State']['Paused']:
                        pod('unpause', cid)
                    pod('rm', '--force', cid)
                except Exception as error:
                    report.setdefault('cleanup_errors', []).append(str(error)); cleanup_ok = False
            for tracked_volume, label in [(volume,'org.anv.discovery'),(lifecycle_volume,'org.anv.run')]:
                if not tracked_volume:
                    continue
                try:
                    p = pod('volume', 'inspect', tracked_volume, expected=None)
                    if p.returncode == 0:
                        assert json.loads(p.stdout)[0]['Labels'][label] == token
                        pod('volume', 'rm', tracked_volume)
                    else:
                        assert b'no such volume' in p.stderr.lower(), 'cannot establish volume absence'
                except Exception as error:
                    report.setdefault('cleanup_errors', []).append(str(error)); cleanup_ok = False
            if managed_pid is not None:
                try:
                    assert call(['/usr/bin/sudo', '-n', '/usr/bin/readlink', '/proc/'+str(managed_pid)+'/exe']).stdout.decode().strip() == str(managed_binary)
                    call(['/usr/bin/sudo', '-n', '/usr/bin/kill', '-TERM', str(managed_pid)])
                except Exception as error:
                    cleanup_ok = False
                    report.setdefault('cleanup_errors', []).append(str(error))
            try:
                service.wait(timeout=25)
            except subprocess.TimeoutExpired:
                cleanup_ok = False
                report.setdefault('cleanup_errors', []).append('dedicated service did not exit on its configured idle deadline; fixture retained')
        if server_socket:
            server_socket.close()
        if not retain_cancel_fixture and service is None:
            if managed_root:
                active = call(['/usr/bin/sudo','-n','/usr/bin/test','-e',managed_root/'profile/service.active'],expected=None)
                if active.returncode == 0:
                    cleanup_ok = False
                elif cleanup_ok:
                    cleanup_ok = call(['/usr/bin/sudo','-n','/usr/bin/rm','-rf','--',managed_root],expected=None).returncode == 0
            if cleanup_ok:
                shutil.rmtree(temporary)
        elif not retain_cancel_fixture and service.poll() is not None and cleanup_ok:
            if managed_root:
                active = call(['/usr/bin/sudo','-n','/usr/bin/test','-e',managed_root/'profile/service.active'],expected=None)
                if active.returncode == 0:
                    cleanup_ok = False
                    report.setdefault('cleanup_errors',[]).append('controlled service attempt unresolved; exact fixture retained')
                # Product profiles are retained. Fixture administrator removes
                # only the new synthetic root after exact resource reconciliation.
                if cleanup_ok and call(['/usr/bin/sudo', '-n', '/usr/bin/rm', '-rf', '--', managed_root], expected=None).returncode != 0:
                    cleanup_ok = False
            if cleanup_ok:
                p = call(['/usr/bin/sudo', '-n', '/usr/bin/rm', '-rf', '--', temporary], expected=None)
                cleanup_ok = p.returncode == 0
        if retain_cancel_fixture:
            cleanup_ok=False
            report['fixture_and_service_teardown_skipped']=True
            if report.get('retained_refusal_pass') is True:
                if not (service is not None and service.poll() is None and managed_root is not None and report.get('error') is None and lifecycle_pending is False and forward_pending is False):
                    report['retained_refusal_pass']=False
                    report['error']='retained service/prerequisite disappeared before final receipt'
        caps['exact_fixture_cleanup'] = cleanup_ok
        report['qualification_pass'] = bool(caps) and all(caps.values()) and 'error' not in report
        (output / 'discovery.json').write_text(json.dumps(report, indent=2)+'\n')
        if retain_cancel_fixture and report.get('retained_refusal_pass') is False:
            raise RuntimeError('retained refusal final receipt failed; exact fixture kept')
    # Only this generated fixture's synthetic observations. Never print host
    # credentials, owner project input, arbitrary files or inherited host env.
    observed = {k: report[k] for k in ['version', 'guard_inspect', 'guard_facts', 'workspace_facts', 'writer_inspect', 'volume_inspect', 'reader_inspect', 'reader_facts', 'direct_frozen_copy_verified', 'required_capabilities'] if k in report}
    print('ANV_DISCOVERY_JSON='+json.dumps(observed, separators=(',', ':')))
    print('Podman synthetic capability discovery: '+('PASS' if report['qualification_pass'] else 'FAIL')+'; production support and full native/VM/online gates remain incomplete')
    if not report['qualification_pass']:
        if args.managed_service:
            print('ANV_SERVICE_DEPENDENCY_METADATA='+json.dumps(report.get('managed_dependency_metadata',{}),separators=(',',':')))
            print('ANV_SERVICE_FAILED_ROLE_METADATA='+json.dumps(report.get('managed_failed_role_metadata',{}),separators=(',',':')))
        print(report.get('error', json.dumps(caps)))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
