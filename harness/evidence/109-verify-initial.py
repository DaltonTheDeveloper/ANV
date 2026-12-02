"""Replay the preserved initial failure; optional ZIP_DIRECTORY verifies20 ZIPs.

This verifies the original partial result only, never missing/unrun cases.
"""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys

if not __debug__: raise SystemExit('Optimized Python cannot verify evidence')
ROOT=Path(__file__).resolve().parents[2]
EVIDENCE=Path(__file__).resolve().parent
proof=json.loads((EVIDENCE/'109-initial-native-results.json').read_text())
assert proof['classification']=='INITIAL_PARTIAL_NATIVE_ATTEMPT_NOT_MATRIX_QUALIFICATION'
assert all(proof[k] is False for k in ['full_product_completion','full_matrix_qualified','action_barrier','provider_recovery','public_work_admission'])
original={}
exec(compile(subprocess.check_output(['git','show',proof['source_commit']+':harness/publication_matrix.py'],cwd=ROOT),'<original-pinned-validator>','exec'),original)
if len(sys.argv)>1:
    zips=Path(sys.argv[1]);assert len(proof['artifacts'])==len({x['id'] for x in proof['artifacts']})==20
    for item in proof['artifacts']:
        raw=(zips/('github-actions-artifact-'+str(item['id'])+'.zip')).read_bytes()
        assert 'sha256:'+hashlib.sha256(raw).hexdigest()==item['digest']

executed=accepted=unrun=0
assert len(proof['matrix_shards'])==8
for shard in proof['matrix_shards']:
    values={}
    for role in ['report','checkpoint']:
        raw=(ROOT/shard[role+'_path']).read_bytes()
        assert hashlib.sha256(raw).hexdigest()==shard[role+'_stored_sha256'] and shard[role+'_compression']=='gzip'
        data=gzip.decompress(raw);assert hashlib.sha256(data).hexdigest()==shard[role+'_sha256']
        values[role]=json.loads(data)
    report,checkpoint=values['report'],values['checkpoint']
    assert report['qualification_pass'] is shard['qualification_pass']
    assert checkpoint['qualification_pass'] is False and checkpoint['cleanup_authority'] is False
    assert report['required_capabilities']['exact_fixture_cleanup'] is (not shard['profile_retained'])
    commands=[c for c in report['commands'] if '-test.run=^TestPodmanPublicationMatrix$' in c['argv']]
    op=report['authenticated_source_free_lifecycle'];binding=op['native_retirement']['locator']['binding']
    rejected=[]
    for case,command in zip(shard['executed_cases'],commands):
        assert command['exit_code']==0
        raw=command['stdout'].encode();assert len(raw)==command['stdout_bytes'] and hashlib.sha256(raw).hexdigest()==command['stdout_sha256']
        try:original['parse_case'](raw,case,report['image']['Id'],op['transaction'],binding)
        except AssertionError:
            rejected.append(case)
            row=json.loads(next(line.split('=',1)[1] for line in raw.decode().splitlines() if line.startswith('ANV_PUBLICATION_MATRIX_OBSERVATION=')))
            stream=base64.b64decode(row['wire']['terminal_stream_receipts'][0]['response'])
            assert stream.split(b'\r\n',1)[0]==b'HTTP/1.1 101 UPGRADED'
        else:accepted+=1
        executed+=1
    assert rejected==shard['original_validator_rejections']
    assert [r['case'] for r in checkpoint['completed_cases']]==shard['original_driver_completed_cases']
    assert checkpoint['pending_case']==shard['pending_case']
    unrun+=len(shard['unrun_cases'])
assert (executed,accepted,unrun)==(48,44,16)
print('PASS original48executed/44accepted/16unrun and4reason-phrase refusals; full matrix/product remains unqualified')
