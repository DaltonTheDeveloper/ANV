"""Replay this checkpoint's downloaded artifact proof, without network access.

Usage: python3 harness/evidence/106-verify-artifacts.py ZIP_DIRECTORY
Files must be named github-actions-artifact-ID.zip; see106-verification.md.
This verifies development evidence only, never release readiness.
"""
import hashlib
import base64
import re
import importlib.util
import json
import pathlib
import stat
import subprocess
import sys
import tempfile
import zipfile

if not __debug__:
    raise SystemExit('Optimized Python cannot verify artifact evidence')
ROOT = pathlib.Path(__file__).resolve().parents[2]
EVIDENCE = pathlib.Path(__file__).resolve().parent
PROOF = json.loads((EVIDENCE / '106-tool-stream-artifacts.json').read_text())
ZIPS = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location('assemble', ROOT / 'scripts/assemble-candidate.py')
assemble = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assemble)
# verify_source intentionally reads its repository's HEAD. Use a private local
# clone pinned to the historical source, so replay still works after doc commits.
# The push and recorded PR merge have the same full Git tree; only the archive's
# explicit ANV-SOURCE-COMMIT marker differs.
SOURCE_VIEW = tempfile.TemporaryDirectory(prefix='anv-git-proof-')
SOURCE_REPO = pathlib.Path(SOURCE_VIEW.name) / 'repo'
subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(ROOT), str(SOURCE_REPO)], check=True)
subprocess.run(['git', '-C', str(SOURCE_REPO), 'update-ref', '--no-deref', 'HEAD', PROOF['source_commit']], check=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(item):
    p = ZIPS / f"github-actions-artifact-{item['id']}.zip"
    assert 'sha256:' + sha(p.read_bytes()) == item['digest'], item['id']
    z = zipfile.ZipFile(p)
    names = z.namelist()
    assert len(names) == len(set(names))
    assert sum(e.file_size for e in z.infolist()) < 150 * 1024 * 1024
    for e in z.infolist():
        assert not stat.S_ISLNK(e.external_attr >> 16)
        assert not e.filename.startswith('/') and '\\' not in e.filename
        assert all(x not in ['', '..'] for x in pathlib.PurePosixPath(e.filename).parts)
    return z


def validate_native_tool_parity(managed):
    row=managed['native_tool_fingerprint_parity']
    assert set(row)=={'classification','service_identity_sha256','tools','seccomp_original_copy_matches','resource_requests_submitted','workspace_admission','provider_order_qualified','full_product_completion'}
    assert row['classification']=='NATIVE_FRESH_TOOL_HASH_PARITY_ONLY'
    assert row['service_identity_sha256']==managed['authenticated_service_api']['identity_sha256']
    assert row['seccomp_original_copy_matches'] is True
    assert type(row['resource_requests_submitted']) is int and row['resource_requests_submitted']==0
    assert all(row[key] is False for key in ['workspace_admission','provider_order_qualified','full_product_completion'])
    assert set(row['tools'])=={'podman','conmon','runtime','seccomp'}
    for key,value in row['tools'].items():
        assert set(value)=={'fingerprint','raw_bytes','two_fresh_streams_match','wrong_expected_hash_refused'}
        assert value['fingerprint']==managed['managed_provision']['tools'][key]
        assert type(value['raw_bytes']) is int and 0<value['raw_bytes']<=(2*1024*1024 if key=='seccomp' else 128*1024*1024)
        assert value['two_fresh_streams_match'] is True and value['wrong_expected_hash_refused'] is True
    commands=[c for c in managed['commands'] if '-test.run=^TestPodmanToolFingerprintParity$' in c['argv']]
    assert len(commands)==1 and commands[0]['exit_code']==0
    output=commands[0]['stdout']
    rows=[json.loads(line.split('=',1)[1]) for line in output.splitlines() if line.startswith('ANV_TOOL_FINGERPRINT_PARITY=')]
    assert rows==[row]
    durations=re.findall(r'(?m)^--- PASS: TestPodmanToolFingerprintParity \(([0-9.]+)s\)$',output)
    assert len(durations)==1 and float(durations[0])==managed['tool_fingerprint_parity_fixture_seconds']
    assert 0<=float(durations[0])<60
    assert managed['required_capabilities']['managed_fresh_stream_full_tool_parity_only'] is True


def validate_cpu_profile(z,managed):
    meta=managed['forward_cpu_profile']
    assert meta['classification']=='SYNTHETIC_FIXTURE_CPU_SAMPLES_ONLY' and meta['path']=='forward-cpu.pprof'
    assert meta['available'] is True and meta['qualification_authority'] is False and meta['deadline_change'] is False
    raw=z.read('backend-managed-out/'+meta['path'])
    assert 0<len(raw)==meta['size_bytes']<=4*1024*1024 and hashlib.sha256(raw).hexdigest()==meta['sha256']
    return raw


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

def checksums(z, prefix=''):
    listed = set()
    for line in z.read(prefix + 'SHA256SUMS').decode().splitlines():
        digest, name = line.split(None, 1)
        # Per-target build manifests contain flat files. The combined candidate
        # also checksums its packaging/ directory; archive() validates all paths.
        if prefix:
            assert pathlib.PurePosixPath(name).name == name
        assert name not in listed
        listed.add(name)
        assert sha(z.read(prefix + name)) == digest, name
    return listed


def source(z, prefix, commit):
    with tempfile.TemporaryDirectory(prefix='anv-source-proof-') as d:
        p = pathlib.Path(d) / 'source.tar.gz'
        p.write_bytes(z.read(prefix + 'anv-source.tar.gz'))
        assemble.verify_source(p, commit, SOURCE_REPO)


assert PROOF['all_eight_death_boundaries_verified_on_all_six_native_targets'] is True
assert PROOF['basic_forward_order_only_verified_in_all_four_bundles'] is True
assert all(PROOF[x] is False for x in ['full_forward_fault_matrix_qualified','provider_order_qualified','action_barrier','provider_recovery','public_work_admission'])
assert len(PROOF['artifacts']) == PROOF['verified_zip_count'] == 12
assert len({x['id'] for x in PROOF['artifacts']}) == 12
expected_targets = {'linux/amd64','linux/arm64','darwin/amd64','darwin/arm64','windows/amd64','windows/arm64'}
assert len(PROOF['native_reports']) == 6 and {x['target'] for x in PROOF['native_reports']} == expected_targets
assert sum(x['name'].startswith('native-core-') for x in PROOF['artifacts']) == 6
assert {x['name'].removeprefix('native-core-').replace('-','/') for x in PROOF['artifacts'] if x['name'].startswith('native-core-')} == expected_targets
assert sorted(x['name'] for x in PROOF['artifacts'] if x['name'].startswith('podman-discovery-')) == ['podman-discovery-amd64']*2 + ['podman-discovery-arm64']*2
expected_commits = {PROOF['source_commit'], PROOF['pr_merge_source_commit']}
assert len(expected_commits) == 2
backend_sources = {46889311937:PROOF['source_commit'],46889323207:PROOF['pr_merge_source_commit']}
assert all(sum(x['run_id']==rid and x['name']==name for x in PROOF['artifacts'])==1 for rid in backend_sources for name in ['podman-discovery-amd64','podman-discovery-arm64'])
assert subprocess.check_output(['git','-C',str(ROOT),'rev-parse',PROOF['source_commit']+'^{tree}'],text=True).strip() == PROOF['push_and_pr_full_git_tree']
commit_bytes = (ROOT / PROOF['pr_merge_commit_object']['path']).read_bytes()
assert sha(commit_bytes) == PROOF['pr_merge_commit_object']['sha256']
assert hashlib.sha1(b'commit '+str(len(commit_bytes)).encode()+b'\0'+commit_bytes).hexdigest() == PROOF['pr_merge_source_commit']
assert commit_bytes.split(b'\n',1)[0] == ('tree '+PROOF['push_and_pr_full_git_tree']).encode()
combined = [x for x in PROOF['artifacts'] if x['name'] == 'anv-six-native-development-candidate']
assert len(combined) == 2 and {x['source_commit'] for x in combined} == expected_commits
assert next(x['source_commit'] for x in combined if x['run_id']==46889312210) == PROOF['source_commit']
assert next(x['source_commit'] for x in combined if x['run_id']==46889323309) == PROOF['pr_merge_source_commit']
reference = {}
def validate_api(operation,token,lifecycle_volume,image):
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

for item in combined:
    with archive(item) as z:
        assert checksums(z) == set(z.namelist()) - {'SHA256SUMS'}
        commit = z.read('SOURCE_COMMIT').decode().strip()
        assert commit == item['source_commit']
        source(z, '', commit)
        binaries = {n: z.read(n) for n in PROOF['binary_checksums']}
        for name, data in binaries.items():
            assert sha(data) == PROOF['binary_checksums'][name]
        if reference:
            assert reference == binaries
        else:
            reference = binaries

for item in PROOF['artifacts']:
    if item['name'].startswith('native-core-'):
        target = item['name'].removeprefix('native-core-')
        binary = 'anv-' + target + ('.exe' if target.startswith('windows-') else '')
        with archive(item) as z:
            report = json.loads(z.read('native-core.json'))
            expected = next(x for x in PROOF['native_reports'] if x['target'] == target.replace('-', '/'))
            assert sha(z.read('native-core.json')) == expected['log_sha256']
            assert report['source_commit'] == PROOF['source_commit']
            assert report['target'] == target.replace('-','/')
            assert report['runner_observations']['system']+'/'+report['runner_observations']['architecture'] == report['target']
            assert report['runner_observations']['execution_method'] == 'native'
            assert report['runner_observations']['translated'] is False
            tests = [x for x in report['commands'] if x['argv'] == ['go', 'test', '-count=1', '-v', './...'] and x['exit_code'] == 0]
            assert len(tests) == 1
            for name in ['TestV2ProviderProtocolMetadataAndLegacyExclusion', 'TestV2ProviderProtocolClosedTransitions', 'TestV2ProviderProtocolCanonicalReceiptsAndBudget', 'TestV2ProviderProtocolPublicationFailureAndNoCleanup', 'TestJournaledPodmanImmutableModeAndNoLegacyCleanup', 'TestJournaledPodmanClosedFailedAndCancellationRefusals', 'TestJournaledPodmanStrictPreallocationEnvelope', 'TestJournaledPodmanTracePrefixAndForwarding']:
                assert name in expected['required_native_tests_pass']
                assert '--- PASS: '+name+' (' in tests[0]['stdout'], name
            for name in ['TestPodmanLivePublicationOriginalAssociation','TestPodmanLivePublicationOriginalHandleClosure','TestPodmanLivePublicationClosedKindsAndFreshBinding','TestPodmanLivePublicationFullBoundaryPreservation']:
                assert name in expected['required_native_tests_pass']
            for name in ['TestServiceToolStreamingDigestParity','TestServiceToolStreamingDigestBoundsAndFaults','TestServiceToolStreamingFreshSameHandle']:
                assert name in expected['required_native_tests_pass']
            for name in expected['required_native_tests_pass']:
                assert '--- PASS: ' + name + ' (' in tests[0]['stdout'], name
            for stage in ['before-open','created','partial','complete-unsynced','file-synced','file-closed','directory-synced','published']:
                assert '--- PASS: TestV2NativeStartProcessDeathBoundaries/'+stage+' (' in tests[0]['stdout'], stage
            assert 'differential_created_cases=3355' in tests[0]['stdout']
            assert report['workspace_journal_native_storage_lease_and_cli_verified']
            assert report['two_clean_native_builds_identical']
            assert any(len(x['argv']) == 3 and x['argv'][1] == 'runtime-init' and x['exit_code'] == 0 for x in report['commands'])
            for prefix in ['build-a/', 'build-b/']:
                checksums(z, prefix)
                source(z, prefix, PROOF['source_commit'])
                assert z.read(prefix + binary) == reference[binary]
            assert z.read('anv' + ('.exe' if target.startswith('windows-') else '')) == reference[binary]
    elif item['name'].startswith('podman-discovery-'):
        with archive(item) as z:
            unmanaged = json.loads(z.read('backend-out/discovery.json'))
            managed = json.loads(z.read('backend-managed-out/discovery.json'))
            life = json.loads(z.read('service-lifecycle-out/lifecycle.json'))
            assert all(x['qualification_pass'] for x in [unmanaged, managed, life])
            assert managed['source_commit'] == item['source_commit']
            assert unmanaged['source_commit'] == managed['source_commit']
            assert 'source_commit' not in life  # Same checked workflow job/bundle, no self-reported source field.
            assert managed['source_commit'] == backend_sources[item['run_id']]
            assert not managed['production_backend_enabled'] and not life['production_workspace_admission']
            assert all(managed['required_capabilities'].values()) and all(life['checks'].values())
            assert managed['authenticated_service_api']['same_authenticated_request_connection']
            assert managed['authenticated_service_api']['changed_authority_refused']
            phases = managed['host_kernel_measurements']
            assert [x['phase'] for x in phases] == ['running', 'permissive', 'observer-namespace', 'frozen', 'volume-mode', 'running', 'frozen']
            positives = [x for x in phases if 'measurement' in x]
            assert [x['measurement']['frozen'] for x in positives] == [False, True, False, True]
            for x in positives:
                assert len(x['measurement']['checks']) == 8 and all(x['measurement']['checks'].values())
                assert x['measurement']['identity'] == positives[0]['measurement']['identity']
                assert x['changed_expected_identity_refused'] and x['wrong_actual_frozen_phase_refused']
            assert phases[1]['actual_host_measurement_refused']
            assert phases[2]['actual_native_fault_refused'] and phases[4]['actual_native_fault_refused']
            assert all(x['workspace_admission'] is False for x in phases)
            ops = managed['authenticated_source_free_lifecycle']
            assert ops['workspace_admission'] is False and ops['unknown_create_retained'] is False
            assert len(ops['checks']) == 18 and all(ops['checks'].values())
            measurements = ops['kernel_measurements']
            assert [x['frozen'] for x in measurements] == [False, False, True, False, True]
            assert all(x['identity'] == measurements[0]['identity'] and len(x['checks']) == 8 and all(x['checks'].values()) for x in measurements)


# Compare preserved reports to their digest-verified ZIP bytes and validate the
# finite command outcomes independently of the nine fixture check booleans.
for item in PROOF['artifacts']:
    if item['name'].startswith('native-core-'):
        target = item['name'].removeprefix('native-core-').replace('-', '/')
        saved = next(x for x in PROOF['native_reports'] if x['target'] == target)
        with archive(item) as z:
            assert (ROOT / saved['log_path']).read_bytes() == z.read('native-core.json')
            report = json.loads(z.read('native-core.json'))
            output = next(x['stdout'] for x in report['commands'] if x['argv'] == ['go','test','-count=1','-v','./...'])
            diagnostics = [line.strip() for line in output.splitlines() if 'synthetic-empty-lease' in line or 'synthetic-live-root' in line]
            assert diagnostics == saved['native_diagnostics']
            if target.startswith('windows/'):
                assert any('lock_violation=true' in line for line in diagnostics)
                assert any('unchanged_custody=true' in line and 'quiescent_rename_succeeded=true' in line for line in diagnostics)
    elif item['name'].startswith('podman-discovery-'):
        with archive(item) as z:
            managed = json.loads(z.read('backend-managed-out/discovery.json'))
            ops = managed['authenticated_source_free_lifecycle']
            assert ops['exec_unresolved'] is False
            assert ops['classification'] == 'AUTHENTICATED_SYNTHETIC_API_OBSERVATIONS_ONLY'
            assert ops['provider_order_qualified'] is False
            validate_api(ops,ops['transaction'],ops['volume'],managed['image']['Id'])
            validate_forward_prototype(managed['authenticated_forward_prototype'],managed['image']['Id'],ops['transaction'],ops['native_retirement']['locator']['binding'])
            assert PROOF['local_publication_two_scoped_refusals_verified_in_all_four_bundles'] is True
            assert managed['required_capabilities']['managed_local_publication_two_refusals_only'] is True
            assert PROOF['fresh_native_tool_full_stream_parity_verified_in_all_four_bundles'] is True
            validate_native_tool_parity(managed)
            cpu = validate_cpu_profile(z,managed)
            arch = item['name'].removeprefix('podman-discovery-')
            event = 'push' if item['run_id'] == 46889311937 else 'pr'
            assert (EVIDENCE / f'105-profile-{arch}-{event}.pprof').read_bytes() == cpu
            scenarios=['sync-before-exec','phase-during-ack']
            faults=managed['native_local_publication_faults']
            assert len(faults)==2 and [q['scenario'] for q in faults]==scenarios
            assert set(managed['local_publication_fault_fixture_seconds'])==set(scenarios)
            for q,scenario in zip(faults,scenarios):
                validate_local_publication_fault(q,scenario,managed['image']['Id'],ops['transaction'],ops['native_retirement']['locator']['binding'])
                assert 0 < managed['local_publication_fault_fixture_seconds'][scenario] < 210

            assert managed['required_capabilities']['managed_forward_prototype_basic_order_only'] is True
            for key in ['source_free_lifecycle_fixture_seconds','forward_prototype_fixture_seconds']:
                assert type(managed[key]) in [int,float] and 0 < managed[key] < 210

            native_metadata = ops['native_locator_metadata']
            assert set(native_metadata) == {'actual_original_live_capture','same_known_cid_parent_and_binding','exclusive_private_publication','exact_locator_reopened_after_writer_close','recovered_work_and_native_ack_refused','synthetic_model_prefix_not_provider_order'} and all(native_metadata.values())
            retirement = ops['native_retirement']
            locator = retirement['locator']
            assert locator['container_id'] == ops['container']
            assert locator['init'] == ops['kernel_measurements'][0]['identity']
            assert locator['binding']['transaction'] == ops['transaction']
            assert locator['binding']['image'] == 'sha256:'+managed['image']['Id']
            assert locator['cgroup_mount_id'] > 0
            assert retirement['running'] == {'init_retired':False,'domain':'populated','retired_snapshot':False}
            retired = retirement['after_normal_acknowledged_delete']
            assert retired['init_retired'] is True and retired['retired_snapshot'] is True
            assert retired['domain'] in ['empty','absent']
            refusals = retirement['changed_identity_refusals']
            assert set(refusals) == {'boot','service','profile','root','mount','ancestor','leaf'} and all(refusals.values())
            controls = retirement['separate_synthetic_kernel_tree_controls']
            assert set(controls) == {'separate_synthetic_tree_not_captured_container','direct_empty_but_descendant_populated_refused','whole_domain_empty_snapshot','exact_final_leaf_absence_snapshot','replaced_leaf_refused','missing_ancestor_refused','replaced_ancestor_refused','exact_synthetic_tree_cleanup'} and all(controls.values())
            assert retirement['action_barrier'] is False and retirement['cleanup_authority'] is False
            metadata = ops['v2_intent_metadata']
            assert set(metadata) == {'actual_service_and_native_epoch_binding','distinct_metadata_transaction','active_lease_refused','common_v1_reservation_refused','changed_epoch_refused','v1_authority_refused','reopened_intent_cleanup_only','no_resource_started_record_published'} and all(metadata.values())
            custody = ops['retained_custody']
            assert custody['parent_identity'] == custody['parent_identity_after_unmount']
            assert all(custody[k] is True for k in ['changed_parent_mode_refused_permanently','closed_session_refused','live_data_identity_changed_after_unmount','removed_parent_refused'])
            commands = ops['finite_exec']
            assert len(commands) == 14 and all(x['terminal_verified'] for x in commands)
            assert [x['exit_code'] for x in commands] == [0,0,0,1,124,125,126,127,0,1,0,0,0,127]
            assert [x['refused'] for x in commands] == [False,False,False,False,False,True,True,True,False,False,False,False,False,True]
            assert [x['input_bytes'] for x in commands[:3]] == [0,16,64005]
            assert all(x['wire'] == {'status':101,'content_type':'tcp','upgrade':'application/vnd.docker.multiplexed-stream','connection':'Upgrade'} for x in commands)
            saved = next(x for x in PROOF['managed_service_artifacts'] if x['artifact_id'] == item['id'])
            path = ROOT / saved['path']
            assert sha(path.read_bytes()) == saved['sha256']
            record = json.loads(path.read_bytes())
            assert record['managed'] == managed
            assert record['unmanaged'] == json.loads(z.read('backend-out/discovery.json'))
            assert record['lifecycle'] == json.loads(z.read('service-lifecycle-out/lifecycle.json'))

print('Verified12ZIP digests, exact Git archives,6native build pairs/cross-run binaries,4native tool-parity/basic-forward/two-scoped-fault bundles and preserved CPU samples. Full release remains BLOCKED.')
