"""Strict scoped publication evidence; no provider or cleanup authority."""
import base64
import hashlib
import json
import re

KINDS = ['exec-create-begin','exec-create-ack','exec-start-begin','exec-terminal-ack',
         'pause-begin','pause-ack','unpause-begin','unpause-ack']
CHECKS = {'native_proc_and_cgroup2','pidfd_and_birth_binding','uid_caps_nnp_seccomp',
          'private_namespaces','loopback_only_network','readonly_root_bounded_tmpfs',
          'effective_resources','effective_freezer_state'}
COMMAND = "printf 'synthetic publication stdout\\n'; printf 'synthetic publication stderr\\n' >&2; exit 0"


def _object(pairs):
    result = {}
    for key,value in pairs:
        assert key not in result
        result[key] = value
    return result


def _constant(value):
    raise ValueError('nonfinite JSON constant')


def _json(raw):
    return json.loads(raw,object_pairs_hook=_object,parse_constant=_constant)


def _uint(value, bits=64, minimum=0):
    assert type(value) is int and minimum <= value < 2**bits


def _fields(value, names):
    # Go's struct encoding has a fixed field order as well as a closed schema.
    assert type(value) is dict and list(value) == names.split()


def _native_id(value):
    assert type(value) is str and len(value)<128 and re.fullmatch(r'unix:(0|[1-9][0-9]*):(0|[1-9][0-9]*)',value)
    for part in value.split(':')[1:]: assert int(part)<2**64


def _binding(value):
    _fields(value,'domain version backend policy service_sha256 boot_epoch_sha256 profile_root_identity graph_identity image transaction')
    assert value['domain']=='ANV-PODMAN-WORKSPACE-JOURNAL-2' and type(value['version']) is int and value['version']==2
    assert value['backend']=='podman' and value['policy']=='native-rootful-linux-offline-1'
    for key in ['service_sha256','boot_epoch_sha256']: assert re.fullmatch('[0-9a-f]{64}',value[key])
    for key in ['profile_root_identity','graph_identity']: _native_id(value[key])
    assert re.fullmatch('sha256:[0-9a-f]{64}',value['image']) and re.fullmatch('[0-9a-f]{32}',value['transaction'])


def _directory(value, sandbox=False):
    _fields(value,'device inode mode uid gid')
    _uint(value['device']);_uint(value['inode'],minimum=1)
    for key in ['mode','uid','gid']: _uint(value[key],bits=32)
    mode = value['mode']
    assert mode & 0o170000 == 0o040000 and mode & 0o7000 == 0
    if sandbox: assert value['uid']==value['gid']==65534 and mode & 0o7777 == 0o700
    else: assert value['uid']==0 and mode & 0o22 == 0


def _locator(value, binding, cid, identity):
    _fields(value,'domain binding container_id init cgroup_root cgroup_mount_id cgroup_nodes')
    assert value['domain']=='ANV-NATIVE-RETIREMENT-LOCATOR-1' and value['binding']==binding and value['container_id']==cid and value['init']==identity
    assert len(json.dumps(value,separators=(',',':')).encode())<=16384
    _binding(value['binding']);_fields(identity,'pid birth cgroup')
    # Dict equality treats int/float/bool as equal and ignores nested order.
    # Compare the independently validated identity's canonical typed encoding.
    assert json.dumps(value['init'],separators=(',',':'))==json.dumps(identity,separators=(',',':'))
    _uint(identity['pid'],bits=31,minimum=2)
    assert re.fullmatch('[1-9][0-9]*',identity['birth']) and int(identity['birth'])<2**64
    path = identity['cgroup']
    assert len(path)<=512 and re.fullmatch(r'/[a-zA-Z0-9/_.:-]+',path) and path.endswith('/libpod-'+cid)
    parts = path[1:].split('/')
    assert 1<=len(parts)<=16 and all(p not in ['','.','..'] for p in parts)
    _directory(value['cgroup_root']);_uint(value['cgroup_mount_id'],minimum=1)
    nodes = value['cgroup_nodes']
    assert type(nodes) is list and len(nodes)==len(parts)
    seen = {value['cgroup_root']['inode']}
    for i,node in enumerate(nodes):
        _fields(node,'relative identity');_directory(node['identity'])
        assert node['relative']=='/'.join(parts[:i+1]) and node['identity']['device']==value['cgroup_root']['device']
        assert node['identity']['inode'] not in seen;seen.add(node['identity']['inode'])


def _journal_schema(records, raw, binding, cid, identity):
    """Closed canonical fixture envelope plus native locator metadata checks.

    This checks recorded claims only. The actual Go trace separately parses and
    applies the production V2 model before writes; neither proves native facts.
    """
    _binding(binding)
    seen = set()
    for i,(record,data) in enumerate(zip(records,raw)):
        names = 'domain sequence file_identity previous_file_identity previous_sha256 kind intent container_id parent_custody'
        if i==7: names += ' retirement'
        if record['kind']=='exec-create-ack': names += ' execution_id'
        _fields(record,names)
        # All allowed fixture metadata strings are ASCII; this is the exact Go
        # compact struct encoding, without whitespace/alternate escape forms.
        canonical = json.dumps(record,separators=(',',':'),ensure_ascii=False).encode()
        assert canonical==data
        _native_id(record['file_identity'])
        assert record['file_identity'] not in seen;seen.add(record['file_identity'])
        if i==0:
            intent = record['intent']
            _fields(intent,'binding runtime_root_identity runtime_marker_identity lease_identity')
            _binding(intent['binding'])
            assert intent['binding']==binding
            for key in ['runtime_root_identity','runtime_marker_identity','lease_identity']: _native_id(intent[key])
        else: assert record['intent'] is None
        if i==7:
            parent = record['parent_custody'];_fields(parent,'root graph volumes parent')
            for role in parent: _directory(parent[role],sandbox=role=='parent')
            for role,field in [('root','profile_root_identity'),('graph','graph_identity')]:
                assert 'unix:%d:%d'%(parent[role]['device'],parent[role]['inode'])==binding[field]
            _locator(record['retirement'],binding,cid,identity)
        else: assert record['parent_custody'] is None


def case_names(shard):
    if shard not in ['exec','phase']:
        raise ValueError('unknown publication shard')
    kinds = KINDS[:4] if shard == 'exec' else KINDS[4:]
    return [mode+':'+kind for mode in ['directory-error','cancel'] for kind in kinds]


def parse_case(stdout, name, image, original_tx, expected_binding):
    """Only a complete passing process can supply one scoped observation."""
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify publication output')
    lines = stdout.decode().splitlines()
    rows = [_json(line.removeprefix('ANV_PUBLICATION_MATRIX_OBSERVATION='))
            for line in lines if line.startswith('ANV_PUBLICATION_MATRIX_OBSERVATION=')]
    durations = re.findall(r'(?m)^--- PASS: TestPodmanPublicationMatrix \(([0-9]+(?:\.[0-9]+)?)s\)$',stdout.decode())
    assert len(rows) == len(durations) == 1 and lines[-1]=='PASS' and lines.count('PASS')==1
    assert not any(line=='FAIL' or line.startswith(('--- FAIL:', '--- SKIP:', 'ANV_PUBLICATION_MATRIX_FAILURE=')) for line in lines)
    seconds = float(durations[0])
    assert 0 <= seconds <= 180
    validate_case(rows[0],name,image,original_tx,expected_binding)
    return rows[0], seconds


def validate_case(row, name, image, original_tx, expected_binding):
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify publication matrix')
    mode, kind = name.split(':')
    assert mode in ['directory-error','cancel'] and kind in KINDS
    n = KINDS.index(kind)
    index, posts = 8+n%4, [3,4,4,5,3,4,4,5][n]
    execution, paused, blocked = n < 4, n in [5,6], n in [1,2,3]
    assert set(row) == {'classification','case','transaction','container','binding','original_identity','published_records','publication_tail','injected_count','journal_poisoned','operation_context_canceled','fixture_deadline_exceeded','outer_service_healthy','producer_failed','original_owned_caps_closed','producer_exec_blocked','trace','wire','producer_post_count','subsequent_traced_io','result_withheld','export_withheld','legacy_cleanup_refused','administrator_exec_inspect','administrator_native_phase','administrator_exact_teardown','administrator_scope','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission'}
    assert row['classification'] == 'SCOPED_NATIVE_PUBLICATION_SEAM_ONLY' and row['case'] == name
    tx = hashlib.sha256(('ANV-PUBLICATION-MATRIX-1/'+name+'/'+original_tx).encode()).hexdigest()[:32]
    cid = row['container']
    assert row['transaction'] == tx != original_tx and re.fullmatch('[0-9a-f]{64}',cid)
    binding = dict(expected_binding, transaction=tx)
    assert row['binding'] == binding and binding['image'] == 'sha256:'+image
    _binding(row['binding'])
    for key in ['outer_service_healthy','producer_failed','original_owned_caps_closed','result_withheld','export_withheld','legacy_cleanup_refused','administrator_exact_teardown']:
        assert row[key] is True
    for key in ['fixture_deadline_exceeded','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission']:
        assert row[key] is False
    assert row['journal_poisoned'] is (mode == 'directory-error')
    assert row['operation_context_canceled'] is (mode == 'cancel') and row['producer_exec_blocked'] is blocked
    for key, value in [('injected_count',1),('producer_post_count',posts),('subsequent_traced_io',0)]:
        assert type(row[key]) is int and row[key] == value
    assert row['administrator_scope'] == 'separate-fixture-original-known-receipts-only'
    raw = [base64.b64decode(v,validate=True) for v in row['published_records']]
    tail = base64.b64decode(row['publication_tail'],validate=True)
    assert len(raw) == index+(mode == 'cancel')
    if mode == 'directory-error': raw.append(tail)
    else: assert raw[-1] == tail
    records = [_json(v) for v in raw]
    _journal_schema(records,raw,binding,cid,row['original_identity'])
    kinds = ['intent','provider-gates-begin','volume-start','volume-ack','container-start','container-ack','start-begin','start-ack-native'] + (KINDS[:4] if execution else KINDS[4:])[:index-7]
    assert len(raw) == index+1 and [r['kind'] for r in records] == kinds
    for i,(r,value) in enumerate(zip(records,raw)):
        assert len(value) <= (20480 if i == 7 else 4096)
        assert r['domain'] == 'ANV-PODMAN-WORKSPACE-JOURNAL-2' and type(r['sequence']) is int and r['sequence'] == i
        assert re.fullmatch(r'unix:[0-9]+:[0-9]+',r['file_identity'])
        assert r['previous_file_identity'] == (records[i-1]['file_identity'] if i else '')
        assert r['previous_sha256'] == (hashlib.sha256(raw[i-1]).hexdigest() if i else '')
        assert r['container_id'] == (cid if i == 5 else '')
        assert ('execution_id' in r) == (execution and i == 9)
    assert records[0]['intent']['binding'] == binding
    locator = records[7]['retirement']
    assert locator['binding'] == binding and locator['container_id'] == cid and locator['init'] == row['original_identity']
    identity = row['original_identity']
    assert type(identity['pid']) is int and identity['pid'] > 0 and re.fullmatch('[1-9][0-9]*',identity['birth'])
    assert identity['cgroup'].endswith('/libpod-'+cid)
    native = row['administrator_native_phase']
    assert set(native) == {'identity','frozen','checks'} and native['identity'] == identity and native['frozen'] is paused
    assert json.dumps(native['identity'],separators=(',',':'))==json.dumps(identity,separators=(',',':'))
    assert set(native['checks']) == CHECKS and all(v is True for v in native['checks'].values())
    wire = row['wire']
    assert set(wire) == {'dial_attempts','nonempty_write_calls','attempted_write_bytes','returned_write_bytes','write_error','exec_create_receipts','terminal_stream_receipts'}
    assert wire['write_error'] is False
    receipts = wire['exec_create_receipts']
    assert type(receipts) is list and len(receipts) == int(blocked)
    exec_id = ''
    if blocked:
        receipt = receipts[0]
        assert set(receipt) == {'connection','container_id','execution_id','body'}
        exec_id = receipt['execution_id']
        assert re.fullmatch('[0-9a-f]{64}',exec_id) and receipt['container_id'] == cid
        body = base64.b64decode(receipt['body'],validate=True)
        assert 0 < len(body) <= 1024 and _json(body)['Id'] == exec_id
        if len(records) > 9: assert records[9]['execution_id'] == exec_id
        inspect = _json(base64.b64decode(row['administrator_exec_inspect'],validate=True))
        assert inspect['ID'] == exec_id and inspect['ContainerID'] == cid and inspect['DetachKeys'] == 'ctrl-p,ctrl-q'
        assert inspect['OpenStdin'] is False and inspect['OpenStdout'] is True and inspect['OpenStderr'] is True
        assert inspect['Running'] is False and inspect['CanRemove'] is (n == 3)
        assert type(inspect['Pid']) is int and inspect['Pid'] == 0 and type(inspect['ExitCode']) is int and inspect['ExitCode'] == 0
        config = inspect['ProcessConfig']
        assert config['entrypoint'] == '/bin/sh' and config['arguments'] == ['-c',COMMAND]
        assert config['privileged'] is False and config['tty'] is False and config['user'] == '65534:65534'
    else:
        assert row['administrator_exec_inspect'] is None
    states = [('intent','',''),('intent','',''),('volume-start','',''),('volume-ack','',''),('container-start','',''),('container-ack','',''),('starting','start',''),('running','','')]
    states += ([('running','exec-create',''),('running','exec-created',exec_id),('running','exec-start',exec_id),('running','','')] if execution else [('running','pause',''),('paused','',''),('paused','unpause',''),('running','','')])[:index-7]
    events = row['trace']
    assert events and len(events) < 4096
    assert [v['prefix']['record_count'] for v in events] == sorted(v['prefix']['record_count'] for v in events)
    requests, responses, durability = {}, {}, {}
    for i,event in enumerate(events):
        p = event['prefix']; count = p['record_count']
        assert set(p) == {'record_count','tail_kind','tail_sha256','phase','pending','execution_id','valid'}
        assert p['valid'] is True and type(count) is int and 2 <= count <= len(records)
        assert p['tail_kind'] == kinds[count-1] and p['tail_sha256'] == hashlib.sha256(raw[count-1]).hexdigest()
        assert (p['phase'],p['pending'],p['execution_id']) == states[count-1]
        stage = event['stage']
        if stage in ['file-sync','file-close','directory-sync']:
            assert not event.get('connection') and (count,stage) not in durability
            durability[count,stage] = i
        else:
            c = event['connection']; assert type(c) is int and c > 0
            if stage == 'request-write':
                assert c not in requests and event['method'] in ['GET','POST'];requests[c] = (i,event)
            else:
                assert stage == 'response-header' and c not in responses;responses[c] = (i,event)
    assert set(requests) == set(responses) == set(range(1,len(requests)+1))
    assert type(wire['dial_attempts']) is int and wire['dial_attempts'] == len(requests)
    for field in ['nonempty_write_calls','attempted_write_bytes','returned_write_bytes']:
        assert set(wire[field]) == {str(c) for c in requests}
        assert all(type(v) is int and v > 0 for v in wire[field].values())
    assert wire['attempted_write_bytes'] == wire['returned_write_bytes']
    for c,(i,event) in requests.items():
        ri,response = responses[c];assert ri > i and response['prefix'] == event['prefix']
    assert set(durability) == {(count,s) for count in range(3,len(records)+1) for s in ['file-sync','file-close','directory-sync']}
    for count in range(3,len(records)+1):
        a,b,c = [durability[count,s] for s in ['file-sync','file-close','directory-sync']]
        assert a < b < c
        if count < len(records): assert c < durability[count+1,'file-sync']
    route = '/v4.9.3/libpod/'
    post = sorted([(i,e,c) for c,(i,e) in requests.items() if e['method'] == 'POST'])
    expected = [('volumes/create',3,201),('containers/create',5,201),('containers/'+cid+'/start',7,204)]
    if execution:
        if index >= 9: expected.append(('containers/'+cid+'/exec',9,201))
        if index >= 11: expected.append(('exec/'+exec_id+'/start',11,101))
    else:
        if index >= 9: expected.append(('containers/'+cid+'/pause',9,204))
        if index >= 11: expected.append(('containers/'+cid+'/unpause',11,204))
    assert len(post) == posts == len(expected)
    for (i,event,c),(resource,count,status) in zip(post,expected):
        assert event['resource'] == route+resource and event['prefix']['record_count'] == count
        assert durability[count,'directory-sync'] < i and responses[c][1]['status'] == status
        assert responses[c][0] < durability[count+1,'file-sync']
    gets = [(i,e,c) for c,(i,e) in requests.items() if e['method'] == 'GET']
    initial = ['images/'+image+'/json','volumes/anv-work-'+tx+'/exists','containers/anv-'+tx+'/exists?external=false']
    assert [e['resource'] for _,e,_ in gets[:3]] == [route+x for x in initial]
    assert [responses[c][1]['status'] for _,_,c in gets[:3]] == [200,404,404]
    assert all(e['prefix']['record_count'] == 2 and responses[c][0] < durability[3,'file-sync'] for _,e,c in gets[:3])
    extra = gets[3:]
    assert all(e['resource'] == route+'exec/'+exec_id+'/json' for _,e,_ in extra)
    if blocked:
        assert receipts[0]['connection'] == next(c for _,e,c in post if e['resource'] == route+'containers/'+cid+'/exec')
        created = [(i,e,c) for i,e,c in extra if e['prefix']['record_count'] == 9]
        terminal = [(i,e,c) for i,e,c in extra if e['prefix']['record_count'] == 11]
        assert len(created) == 1 and (len(terminal) > 0) is (n == 3) and len(extra) == len(created)+len(terminal)
        for reads,count in [(created,9),(terminal,11)]:
            if not reads: continue
            post_c = next(c for _,e,c in post if e['prefix']['record_count'] == count)
            for i,_,c in reads:
                assert responses[post_c][0] < i < responses[c][0] < durability[count+1,'file-sync'] and responses[c][1]['status'] == 200
    else: assert not extra
    streams = wire['terminal_stream_receipts']
    assert type(streams) is list and len(streams) == int(n == 3)
    if n == 3:
        stream = streams[0]
        assert set(stream) == {'connection','execution_id','response','response_bytes','observed_eof'}
        assert stream['execution_id'] == exec_id and stream['observed_eof'] is True
        assert stream['connection'] == next(c for _,e,c in post if e['resource'] == route+'exec/'+exec_id+'/start')
        data = base64.b64decode(stream['response'],validate=True)
        assert type(stream['response_bytes']) is int and 0 < len(data) == stream['response_bytes'] <= 32768
        header,frames = data.split(b'\r\n\r\n',1);lines = header.split(b'\r\n')
        # Reason phrases carry no upgrade authority. Native Libpod says
        # "UPGRADED"; the portable stream control says "Switching Protocols".
        # Keep the protocol/status exact and accept only bounded visible text.
        assert re.fullmatch(rb'HTTP/1\.1 101(?: [\x20-\x7e]{0,128})?',lines[0])
        fields = {}
        for line in lines[1:]:
            key,value = line.split(b':',1);fields.setdefault(key.lower(),[]).append(value.strip())
        assert fields[b'content-type'] == [b'tcp'] and fields[b'upgrade'] == [b'application/vnd.docker.multiplexed-stream'] and fields[b'connection'] == [b'Upgrade']
        assert b'transfer-encoding' not in fields and b'content-encoding' not in fields and b'content-length' not in fields
        out = {1:b'',2:b''}
        while frames:
            assert len(frames) >= 8 and frames[0] in out and frames[1:4] == b'\0\0\0'
            kind = frames[0];size = int.from_bytes(frames[4:8],'big');assert 8+size <= len(frames)
            out[kind] += frames[8:8+size];frames = frames[8+size:]
        assert out == {1:b'synthetic publication stdout\n',2:b'synthetic publication stderr\n'}


def checkpoint(source, arch, shard, completed, pending):
    if not __debug__:
        raise RuntimeError('Optimized Python cannot verify publication checkpoint')
    expected = case_names(shard)
    assert re.fullmatch('[0-9a-f]{40}',source) and arch in ['amd64','arm64']
    assert [r['case'] for r in completed] == expected[:len(completed)] and len(completed) <= 8
    assert pending == (expected[len(completed)] if len(completed) < 8 else '')
    return {'classification':'INCOMPLETE_PUBLICATION_PROGRESS_ONLY','source_commit':source,'architecture':arch,'shard':shard,'expected_cases':expected,'completed_cases':completed,'pending_case':pending,'qualification_pass':False,'cleanup_authority':False}
