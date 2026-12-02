"""Synthetic evidence parser controls. These cannot qualify a native backend."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from publication_matrix import case_names, checkpoint, parse_case, validate_case, COMMAND, CHECKS

ROOT = Path(__file__).resolve().parents[1]
BASIC = json.loads((ROOT/'harness/evidence/096-synthetic-validator-positive.json').read_text())
ORIGINAL = '1'*32
IMAGE = BASIC['binding']['image'].removeprefix('sha256:')
BINDING = dict(BASIC['binding'],transaction=ORIGINAL)


def encoded(value):
    return base64.b64encode(value).decode()


def positive(name):
    """Adapt the independently retained old synthetic forward trace, not Go output."""
    mode, kind = name.split(':')
    execution = kind.startswith('exec-')
    phase = ['exec-create-begin','exec-create-ack','exec-start-begin','exec-terminal-ack'].index(kind) if execution else ['pause-begin','pause-ack','unpause-begin','unpause-ack'].index(kind)
    blocked, terminal = execution and phase > 0, execution and phase == 3
    tx = hashlib.sha256(('ANV-PUBLICATION-MATRIX-1/'+name+'/'+ORIGINAL).encode()).hexdigest()[:32]
    binding = dict(BINDING,transaction=tx)
    old = [json.loads(base64.b64decode(v)) for v in BASIC['records']]
    records = copy.deepcopy(old[:8] + (old[8:12] if execution else old[20:24])[:phase+1])
    records[0]['intent']['binding'] = binding
    records[7]['retirement']['binding'] = binding
    raw = []
    for i,record in enumerate(records):
        record['sequence'] = i
        record['previous_file_identity'] = records[i-1]['file_identity'] if i else ''
        record['previous_sha256'] = hashlib.sha256(raw[-1]).hexdigest() if i else ''
        raw.append(json.dumps(record,separators=(',',':')).encode())
    events = []
    for event in copy.deepcopy(BASIC['trace']):
        old_count = event['prefix']['record_count']
        if old_count <= 8:
            count = old_count
        elif execution and 9 <= old_count <= 9+phase:
            count = old_count
        elif not execution and 21 <= old_count <= 21+phase:
            count = old_count-12
        else:
            continue
        if event['stage'] in ['request-write','response-header'] and count == len(records):
            continue  # Never dispatch from the failing begin publication.
        event['prefix'].update(record_count=count,tail_sha256=hashlib.sha256(raw[count-1]).hexdigest())
        if 'resource' in event:
            event['resource'] = event['resource'].replace(BASIC['transaction'],tx)
        events.append(event)
    events = [e for e in events if '/archive?' not in e.get('resource','')]
    ids = [e['connection'] for e in events if e['stage'] == 'request-write']
    events = [e for e in events if 'connection' not in e or e['connection'] in ids]
    renumber = {v:i+1 for i,v in enumerate(ids)}
    for e in events:
        if 'connection' in e: e['connection'] = renumber[e['connection']]
    exec_id = old[9]['execution_id']
    requests = [e for e in events if e['stage'] == 'request-write']
    writes = {str(e['connection']):1 for e in requests}
    counts = {str(e['connection']):256 for e in requests}
    receipts = []
    inspect = None
    streams = []
    if blocked:
        conn = next(e['connection'] for e in requests if e['resource'].endswith('/exec'))
        receipts = [dict(connection=conn,container_id=BASIC['container'],execution_id=exec_id,body=encoded(json.dumps({'Id':exec_id}).encode()))]
        inspect = encoded(json.dumps(dict(ID=exec_id,ContainerID=BASIC['container'],DetachKeys='ctrl-p,ctrl-q',OpenStdin=False,OpenStdout=True,OpenStderr=True,Running=False,CanRemove=terminal,Pid=0,ExitCode=0,ProcessConfig=dict(entrypoint='/bin/sh',arguments=['-c',COMMAND],privileged=False,tty=False,user='65534:65534'))).encode())
    if terminal:
        frames = b''
        for stream,data in [(1,b'synthetic publication stdout\n'),(2,b'synthetic publication stderr\n')]:
            frames += bytes([stream,0,0,0])+len(data).to_bytes(4,'big')+data
        response = b'HTTP/1.1 101 Switching Protocols\r\nContent-Type: tcp\r\nUpgrade: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\n\r\n'+frames
        conn = next(e['connection'] for e in requests if '/exec/' in e['resource'] and e['method']=='POST')
        streams = [dict(connection=conn,execution_id=exec_id,response=encoded(response),response_bytes=len(response),observed_eof=True)]
    return dict(classification='SCOPED_NATIVE_PUBLICATION_SEAM_ONLY',case=name,transaction=tx,container=BASIC['container'],binding=binding,original_identity=BASIC['original_identity'],published_records=[encoded(v) for v in (raw[:-1] if mode=='directory-error' else raw)],publication_tail=encoded(raw[-1]),injected_count=1,journal_poisoned=mode=='directory-error',operation_context_canceled=mode=='cancel',fixture_deadline_exceeded=False,outer_service_healthy=True,producer_failed=True,original_owned_caps_closed=True,producer_exec_blocked=blocked,trace=events,wire=dict(dial_attempts=len(requests),nonempty_write_calls=writes,attempted_write_bytes=counts,returned_write_bytes=dict(counts),write_error=False,exec_create_receipts=receipts,terminal_stream_receipts=streams),producer_post_count=sum(e['method']=='POST' for e in requests),subsequent_traced_io=0,result_withheld=True,export_withheld=True,legacy_cleanup_refused=True,administrator_exec_inspect=inspect,administrator_native_phase=dict(identity=BASIC['original_identity'],frozen=not execution and phase in [1,2],checks={k:True for k in CHECKS}),administrator_exact_teardown=True,administrator_scope='separate-fixture-original-known-receipts-only',full_fault_matrix_qualified=False,action_barrier=False,provider_recovery=False,workspace_admission=False)


def rewrite_records(row, change, whitespace=False):
    """Keep all hashes/links/trace consistent so schema controls are nonvacuous."""
    raw = [base64.b64decode(v) for v in row['published_records']]
    error = row['case'].startswith('directory-error:')
    if error: raw.append(base64.b64decode(row['publication_tail']))
    records = [json.loads(v) for v in raw]
    change(records)
    raw = []
    for i,record in enumerate(records):
        record['previous_file_identity'] = records[i-1]['file_identity'] if i else ''
        record['previous_sha256'] = hashlib.sha256(raw[-1]).hexdigest() if i else ''
        value = json.dumps(record,separators=(',',':')).encode()
        raw.append((b' '+value) if whitespace else value)
    row['published_records'] = [encoded(v) for v in (raw[:-1] if error else raw)]
    row['publication_tail'] = encoded(raw[-1])
    for event in row['trace']:
        event['prefix']['tail_sha256'] = hashlib.sha256(raw[event['prefix']['record_count']-1]).hexdigest()


class PublicationEvidenceTests(unittest.TestCase):
    def validate(self,row):
        validate_case(row,row['case'],IMAGE,ORIGINAL,BINDING)

    def refused(self,row):
        with self.assertRaises((AssertionError,ValueError,KeyError,TypeError)):
            self.validate(row)

    def test_all_sixteen_positive_shapes(self):
        for shard in ['exec','phase']:
            for name in case_names(shard):
                with self.subTest(case=name): self.validate(positive(name))

    def test_every_case_negative_invariants(self):
        mutations = {
            'deadline':lambda r:r.update(fixture_deadline_exceeded=True),
            'outer-canceled':lambda r:r.update(outer_service_healthy=False),
            'usable-result':lambda r:r.update(result_withheld=False),
            'usable-export':lambda r:r.update(export_withheld=False),
            'open-capability':lambda r:r.update(original_owned_caps_closed=False),
            'reusable-producer':lambda r:r.update(producer_failed=False),
            'legacy-cleanup':lambda r:r.update(legacy_cleanup_refused=False),
            'no-teardown':lambda r:r.update(administrator_exact_teardown=False),
            'overclaim':lambda r:r.update(action_barrier=True),
            'later-io':lambda r:r.update(subsequent_traced_io=1),
            'boolean-count':lambda r:r.update(injected_count=True),
            'float-count':lambda r:r.update(producer_post_count=float(r['producer_post_count'])),
            'wrong-promotion':lambda r:r['published_records'].append(r['publication_tail']),
            'wrong-mode-poison':lambda r:r.update(journal_poisoned=not r['journal_poisoned']),
            'wrong-mode-context':lambda r:r.update(operation_context_canceled=not r['operation_context_canceled']),
            'wrong-exec-block':lambda r:r.update(producer_exec_blocked=not r['producer_exec_blocked']),
            'wrong-phase':lambda r:r['administrator_native_phase'].update(frozen=not r['administrator_native_phase']['frozen']),
            'unverified-native':lambda r:r['administrator_native_phase']['checks'].update(effective_resources=False),
            'prefix-hash':lambda r:r['trace'][0]['prefix'].update(tail_sha256='0'*64),
            'missing-directory':lambda r:r.update(trace=[e for e in r['trace'] if e['stage']!='directory-sync']),
            'bad-status':lambda r:next(e for e in r['trace'] if e['stage']=='response-header').update(status=500),
            'extra-dial':lambda r:r['wire'].update(dial_attempts=r['wire']['dial_attempts']+1),
            'partial-header-write':lambda r:r['wire']['attempted_write_bytes'].update({'999':4}),
            'short-write':lambda r:r['wire']['returned_write_bytes'].update({'1':1}),
            'write-error':lambda r:r['wire'].update(write_error=True),
            'no-trace':lambda r:r.update(trace=[]),
        }
        for shard in ['exec','phase']:
            for name in case_names(shard):
                for control,mutate in mutations.items():
                    with self.subTest(case=name,control=control):
                        row = positive(name);mutate(row);self.refused(row)

    def test_original_exec_receipt_and_full_io_required(self):
        for mode in ['directory-error','cancel']:
            for kind in ['exec-create-ack','exec-start-begin','exec-terminal-ack']:
                name = mode+':'+kind
                for control in ['missing','wrong-id','wrong-container','wrong-connection','duplicate-body']:
                    with self.subTest(case=name,control=control):
                        row = positive(name);receipt = row['wire']['exec_create_receipts'][0]
                        if control=='missing': row['wire']['exec_create_receipts']=[]
                        elif control=='wrong-id': receipt['execution_id']='0'*64
                        elif control=='wrong-container': receipt['container_id']='0'*64
                        elif control=='wrong-connection': receipt['connection']=1
                        else: receipt['body']=encoded(b'{"Id":"'+receipt['execution_id'].encode()+b'","Id":"'+receipt['execution_id'].encode()+b'"}')
                        self.refused(row)
            for control in ['missing','no-eof','capped-count','truncated','wrong-output','wrong-id','wrong-connection','transfer-encoding','content-length']:
                with self.subTest(mode=mode,control=control):
                    row = positive(mode+':exec-terminal-ack');stream = row['wire']['terminal_stream_receipts'][0]
                    data = base64.b64decode(stream['response'])
                    if control=='missing': row['wire']['terminal_stream_receipts']=[]
                    elif control=='no-eof': stream['observed_eof']=False
                    elif control=='capped-count': stream['response_bytes']+=8
                    elif control=='wrong-id': stream['execution_id']='0'*64
                    elif control=='wrong-connection': stream['connection']=1
                    else:
                        if control=='truncated': data=data[:-1]
                        elif control=='wrong-output': data=data.replace(b'stdout',b'XXXXXX')
                        elif control=='transfer-encoding': data=data.replace(b'Connection: Upgrade\r\n',b'Connection: Upgrade\r\nTransfer-Encoding: chunked\r\n')
                        else: data=data.replace(b'Connection: Upgrade\r\n',b'Connection: Upgrade\r\nContent-Length: 0\r\n')
                        stream.update(response=encoded(data),response_bytes=len(data))
                    self.refused(row)

    def test_canonical_journal_and_native_metadata(self):
        changes = {
            'unknown-record':lambda r:r[1].update(unexpected_field=True),
            'whitespace':lambda r:None,
            'unknown-locator':lambda r:r[7]['retirement'].update(nodes=[]),
            'missing-nodes':lambda r:r[7]['retirement'].update(cgroup_nodes=[]),
            'aliased-inode':lambda r:r[7]['retirement']['cgroup_nodes'][0]['identity'].update(inode=r[7]['retirement']['cgroup_root']['inode']),
            'wrong-node-device':lambda r:r[7]['retirement']['cgroup_nodes'][0]['identity'].update(device=999),
            'wrong-node-path':lambda r:r[7]['retirement']['cgroup_nodes'][0].update(relative='other'),
            'no-mount':lambda r:r[7]['retirement'].update(cgroup_mount_id=0),
            'boolean-mount':lambda r:r[7]['retirement'].update(cgroup_mount_id=True),
            'world-write-root':lambda r:r[7]['retirement']['cgroup_root'].update(mode=0o40777),
            'wrong-parent-owner':lambda r:r[7]['parent_custody']['parent'].update(uid=0),
            'wrong-parent-root':lambda r:r[7]['parent_custody']['root'].update(inode=999),
            'noncanonical-runtime-id':lambda r:r[0]['intent'].update(runtime_root_identity='unix:01:2'),
            'extra-intent':lambda r:r[1].update(intent=r[0]['intent']),
            'extra-parent':lambda r:r[1].update(parent_custody=r[7]['parent_custody']),
            'boolean-sequence':lambda r:r[1].update(sequence=True),
            'float-binding':lambda r:r[0]['intent']['binding'].update(version=2.0),
            'reordered-binding':lambda r:r[0]['intent'].update(binding=dict(reversed(list(r[0]['intent']['binding'].items())))),
            'float-locator-pid':lambda r:r[7]['retirement']['init'].update(pid=float(r[7]['retirement']['init']['pid'])),
            'reordered-locator-init':lambda r:r[7]['retirement'].update(init=dict(reversed(list(r[7]['retirement']['init'].items())))),
        }
        for mode in ['directory-error','cancel']:
            for name,change in changes.items():
                with self.subTest(mode=mode,control=name):
                    row = positive(mode+':exec-terminal-ack')
                    rewrite_records(row,change,whitespace=name=='whitespace')
                    self.refused(row)

    def test_native_upgrade_reason_is_not_status_authority(self):
        for mode in ['directory-error','cancel']:
            for status in [b'HTTP/1.1 101 UPGRADED',b'HTTP/1.1 101 Switching Protocols',b'HTTP/1.1 101']:
                row = positive(mode+':exec-terminal-ack');stream = row['wire']['terminal_stream_receipts'][0]
                data = base64.b64decode(stream['response']);_,rest=data.split(b'\r\n',1)
                data=status+b'\r\n'+rest;stream.update(response=encoded(data),response_bytes=len(data))
                self.validate(row)
            for status in [b'HTTP/1.0 101 UPGRADED',b'HTTP/1.1 200 UPGRADED',b'HTTP/1.1 1010 UPGRADED',b'HTTP/1.1 101\tUPGRADED',b'HTTP/1.1 101 bad\x00text',b'HTTP/1.1 101 '+b'x'*129]:
                row = positive(mode+':exec-terminal-ack');stream = row['wire']['terminal_stream_receipts'][0]
                data = base64.b64decode(stream['response']);_,rest=data.split(b'\r\n',1)
                data=status+b'\r\n'+rest;stream.update(response=encoded(data),response_bytes=len(data))
                self.refused(row)

    def test_process_observation_requires_exact_pass(self):
        row = positive('cancel:exec-terminal-ack')
        output = ('ANV_PUBLICATION_MATRIX_OBSERVATION='+json.dumps(row)+'\n--- PASS: TestPodmanPublicationMatrix (42.00s)\nPASS\n').encode()
        observed,seconds = parse_case(output,row['case'],IMAGE,ORIGINAL,BINDING)
        self.assertEqual(observed,row);self.assertEqual(seconds,42)
        for changed in [b'',output+output,output.replace(b'--- PASS:',b'--- SKIP:'),output.replace(b'\nPASS\n',b'\nFAIL\n'),output+b'FAIL\n',output.replace(b'\nPASS\n',b'\nFAIL\nPASS\n'),output+b'ANV_PUBLICATION_MATRIX_FAILURE={}\n',output.replace(b'(42.00s)',b'(181.00s)'),output.replace(b'"classification":',b'"classification":"SCOPED_NATIVE_PUBLICATION_SEAM_ONLY","classification":')]:
            with self.assertRaises((AssertionError,ValueError,KeyError,TypeError)):
                parse_case(changed,row['case'],IMAGE,ORIGINAL,BINDING)

    def test_checkpoints_are_incomplete_even_after_all_cases(self):
        for shard in ['exec','phase']:
            names = case_names(shard)
            completed = []
            for n in range(9):
                p = checkpoint('a'*40,'arm64',shard,completed,names[n] if n<8 else '')
                self.assertIs(p['qualification_pass'],False);self.assertIs(p['cleanup_authority'],False)
                self.assertEqual(p['classification'],'INCOMPLETE_PUBLICATION_PROGRESS_ONLY')
                if n<8: completed.append(positive(names[n]))
            for rows,pending in [(completed[1:],''),(completed+completed[:1],''),([],''),([],names[1])]:
                with self.assertRaises(AssertionError): checkpoint('a'*40,'amd64',shard,rows,pending)
        for source,arch,shard in [('a'*7,'amd64','exec'),('a'*40,'windows','exec'),('a'*40,'amd64','all')]:
            with self.assertRaises((AssertionError,ValueError)): checkpoint(source,arch,shard,[],'')

    def test_optimized_python_refuses(self):
        script = "from publication_matrix import checkpoint; checkpoint('a'*40,'amd64','exec',[],'directory-error:exec-create-begin')"
        result = subprocess.run([sys.executable,'-O','-c',script],cwd=ROOT/'harness',capture_output=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b'Optimized Python cannot verify',result.stderr)


if __name__ == '__main__': unittest.main()
