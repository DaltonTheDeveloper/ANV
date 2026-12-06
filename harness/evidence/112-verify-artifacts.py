"""Source-bound development artifact replay. Never release qualification.

Producer: python3 SCRIPT ZIP_DIRECTORY --record DOWNLOAD_INDEX
Replay:   python3 harness/evidence/112-verify-artifacts.py ZIP_DIRECTORY
"""
import ast
import base64
import collections
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

if not __debug__: raise SystemExit('Optimized Python cannot verify artifacts')
ROOT = Path('/workspace/ANV') if '--record' in sys.argv else Path(__file__).resolve().parents[2]
EVIDENCE = ROOT/'harness/evidence'
ZIPS = Path(sys.argv[1])
SOURCE = 'eacea810daa22279080272da972ed2e8a15bf15e'
MERGE = '9909c424a9fd285c613064507a9b178c77ae48b1'
RUNS = {46912695257:('push','native-core'),46912713662:('pull_request','native-core'),
        46912694965:('push','backend-discovery'),46912713573:('pull_request','backend-discovery'),
        46912695007:('push','publication-matrix'),46912713641:('pull_request','publication-matrix')}
RECORD = '--record' in sys.argv
if RECORD:
    items = json.loads(Path(sys.argv[sys.argv.index('--record')+1]).read_text())
    proof = dict(classification='SCOPED_DEVELOPMENT_COMPONENT_ONLY',source_commit=SOURCE,
                 pr_merge_source_commit=MERGE,full_product_completion=False,full_fault_matrix_qualified=False,
                 action_barrier=False,provider_recovery=False,public_work_admission=False,
                 artifacts=[{k:x[k] for k in ['run_id','id','name','digest']} for x in items],observations=[])
else:
    proof = json.loads((EVIDENCE/'112-publication-artifacts.json').read_text())
    assert proof['source_commit']==SOURCE and proof['pr_merge_source_commit']==MERGE
    assert proof['classification']=='SCOPED_DEVELOPMENT_COMPONENT_ONLY'
    assert all(proof[k] is False for k in ['full_product_completion','full_fault_matrix_qualified','action_barrier','provider_recovery','public_work_admission'])
    items = proof['artifacts']


def sha(raw): return hashlib.sha256(raw).hexdigest()


def git_blob(name):
    return subprocess.check_output(['git','show',SOURCE+':'+name],cwd=ROOT)


def definitions(raw, names, namespace):
    parsed = ast.parse(raw)
    nodes = [n for n in parsed.body if isinstance(n,ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes}==set(names)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<pinned-source-definitions>','exec'),namespace)


previous = json.loads(git_blob('harness/evidence/106-tool-stream-artifacts.json'))
checks = dict(base64=base64,hashlib=hashlib,json=json,re=re)
definitions(git_blob('harness/evidence/106-verify-artifacts.py'),
            ['validate_forward_prototype','validate_local_publication_fault','validate_native_tool_parity','validate_api'],checks)
matrix = {}
exec(compile(git_blob('harness/publication_matrix.py'),'<pinned-publication-validator>','exec'),matrix)
source_checks = dict(hashlib=hashlib,gzip=gzip,io=io,json=json,pathlib=__import__('pathlib'),subprocess=subprocess,tarfile=tarfile)
definitions(git_blob('scripts/assemble-candidate.py'),['verify_source'],source_checks)

targets = ['linux-amd64','linux-arm64','darwin-amd64','darwin-arm64','windows-amd64','windows-arm64']
expected = []
for rid,(event,workflow) in RUNS.items():
    if workflow=='native-core':
        expected.append((rid,'anv-six-native-development-candidate'))
        if event=='push':expected.extend((rid,'native-core-'+target) for target in targets)
    elif workflow=='backend-discovery':expected.extend((rid,'podman-discovery-'+arch) for arch in ['amd64','arm64'])
    else:expected.extend((rid,'publication-'+arch+'-'+shard) for arch in ['amd64','arm64'] for shard in ['exec','phase'])
assert len(items)==20 and len({x['id'] for x in items})==20
assert collections.Counter((x['run_id'],x['name']) for x in items)==collections.Counter(expected)
merge_bytes = (EVIDENCE/'112-pr-merge-commit.txt').read_bytes()
assert hashlib.sha1(b'commit '+str(len(merge_bytes)).encode()+b'\0'+merge_bytes).hexdigest()==MERGE
tree = subprocess.check_output(['git','rev-parse',SOURCE+'^{tree}'],cwd=ROOT,text=True).strip()
assert merge_bytes.split(b'\n',1)[0]==('tree '+tree).encode()
if not RECORD:
    assert sha(merge_bytes)==proof['pr_merge_commit_sha256'] and tree==proof['full_git_tree']


def archive(item):
    path = ZIPS/('github-actions-artifact-'+str(item['id'])+'.zip')
    assert 'sha256:'+sha(path.read_bytes())==item['digest'],item['id']
    z = zipfile.ZipFile(path)
    assert len(z.namelist())==len(set(z.namelist())) and sum(e.file_size for e in z.infolist())<150*1024*1024
    for e in z.infolist():
        assert not stat.S_ISLNK(e.external_attr>>16) and not e.filename.startswith('/') and '\\' not in e.filename
        assert all(v not in ['','..'] for v in Path(e.filename).parts)
    return z


def sums(z,prefix=''):
    names = set()
    for line in z.read(prefix+'SHA256SUMS').decode().splitlines():
        digest,name = line.split(None,1)
        assert name not in names and sha(z.read(prefix+name))==digest
        names.add(name)
    return names


with tempfile.TemporaryDirectory(prefix='anv-publication-source-') as directory:
    repo = Path(directory)/'repo'
    subprocess.run(['git','clone','--quiet','--shared','--no-checkout',str(ROOT),str(repo)],check=True)
    subprocess.run(['git','-C',str(repo),'update-ref','--no-deref','HEAD',SOURCE],check=True)

    def exact(z,prefix,commit):
        path = Path(directory)/'source.tar.gz'
        path.write_bytes(z.read(prefix+'anv-source.tar.gz'))
        source_checks['verify_source'](path,commit,repo)

    reference = {}
    for item in items:
        if item['name']!='anv-six-native-development-candidate':continue
        event,_ = RUNS[item['run_id']];commit = SOURCE if event=='push' else MERGE
        with archive(item) as z:
            assert sums(z)==set(z.namelist())-{'SHA256SUMS'}
            assert z.read('SOURCE_COMMIT').decode().strip()==commit
            exact(z,'',commit)
            binaries = {name:z.read(name) for name in previous['binary_checksums']}
            assert {name:sha(data) for name,data in binaries.items()}==previous['binary_checksums']
            if reference:assert binaries==reference
            else:reference=binaries
    assert len(reference)==6
    observations = []
    for item in items:
        event,workflow = RUNS[item['run_id']];commit = SOURCE if event=='push' else MERGE
        if item['name']=='anv-six-native-development-candidate':continue
        with archive(item) as z:
            observation = dict(run_id=item['run_id'],artifact_id=item['id'],name=item['name'],source_commit=commit)
            if item['name'].startswith('native-core-'):
                target = item['name'].removeprefix('native-core-');name = 'anv-'+target+('.exe' if target.startswith('windows-') else '')
                raw = z.read('native-core.json');report = json.loads(raw)
                assert report['source_commit']==SOURCE and report['target']==target.replace('-','/')
                runner = report['runner_observations']
                assert runner['system']+'/'+runner['architecture']==report['target'] and runner['execution_method']=='native' and runner['translated'] is False
                assert all(c['exit_code']==c['expected_exit_code'] for c in report['commands'])
                tests = [c for c in report['commands'] if c['argv']==['go','test','-count=1','-v','./...'] and c['exit_code']==0]
                assert len(tests)==1
                required = next(r['required_native_tests_pass'] for r in previous['native_reports'] if r['target']==report['target'])
                required += ['TestPublicationMatrixClosedPlan','TestPublicationMatrixReceiptAndPartialWrite','TestPublicationMatrixTerminalReceiptEOFAndBounds']
                assert all('--- PASS: '+name+' (' in tests[0]['stdout'] for name in required)
                assert 'differential_created_cases=3355' in tests[0]['stdout']
                for stage in ['before-open','created','partial','complete-unsynced','file-synced','file-closed','directory-synced','published']:
                    assert '--- PASS: TestV2NativeStartProcessDeathBoundaries/'+stage+' (' in tests[0]['stdout']
                assert report['two_clean_native_builds_identical'] is True and report['workspace_journal_native_storage_lease_and_cli_verified'] is True
                for prefix in ['build-a/','build-b/']:
                    sums(z,prefix);exact(z,prefix,SOURCE);assert z.read(prefix+name)==reference[name]
                assert z.read('anv'+('.exe' if target.startswith('windows-') else ''))==reference[name]
                observation.update(report_sha256=sha(raw),required_native_tests=required,binary_sha256=sha(reference[name]))
                saved = EVIDENCE/('112-native-'+target+'.json.gz')
            else:
                publication = workflow=='publication-matrix'
                raw = z.read('discovery.json' if publication else 'backend-managed-out/discovery.json')
                report = json.loads(raw)
                arch = item['name'].split('-')[1 if publication else 2]
                assert report['source_commit']==commit and report['host']['system']=='Linux'
                assert report['host']['machine']=={'amd64':'x86_64','arm64':'aarch64'}[arch]
                assert report['qualification_pass'] is True and report['production_backend_enabled'] is False and 'error' not in report
                assert report['required_capabilities'] and all(v is True for v in report['required_capabilities'].values())
                op = report['authenticated_source_free_lifecycle'];image = report['image']['Id'];tx = op['transaction'];binding = op['native_retirement']['locator']['binding']
                assert len(op['checks'])==18 and all(v is True for v in op['checks'].values()) and op['workspace_admission'] is False and op['exec_unresolved'] is False
                checks['validate_api'](op,tx,op['volume'],image)
                checks['validate_native_tool_parity'](report)
                checks['validate_forward_prototype'](report['authenticated_forward_prototype'],image,tx,binding)
                assert [r['scenario'] for r in report['native_local_publication_faults']]==['sync-before-exec','phase-during-ack']
                for fault in report['native_local_publication_faults']:
                    checks['validate_local_publication_fault'](fault,fault['scenario'],image,tx,binding)
                prefix = '' if publication else 'backend-managed-out/'
                cpu = report['forward_cpu_profile'];data = z.read(prefix+'forward-cpu.pprof')
                assert cpu['available'] is True and cpu['qualification_authority'] is False and cpu['deadline_change'] is False
                assert 0<len(data)==cpu['size_bytes']<=4*1024*1024 and sha(data)==cpu['sha256']
                if publication:
                    _,arch,shard = item['name'].split('-');expected_cases = matrix['case_names'](shard)
                    value = report['publication_matrix']
                    assert set(value)=={'classification','shard','expected_cases','cases','full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission'}
                    assert value['classification']=='SCOPED_NATIVE_PUBLICATION_SEAMS_ONLY' and value['shard']==shard and value['expected_cases']==expected_cases
                    assert all(value[k] is False for k in ['full_fault_matrix_qualified','action_barrier','provider_recovery','workspace_admission'])
                    assert [r['case'] for r in value['cases']]==expected_cases and set(report['publication_case_seconds'])==set(expected_cases)
                    commands = [c for c in report['commands'] if '-test.run=^TestPodmanPublicationMatrix$' in c['argv']]
                    assert len(commands)==8
                    for row,case,command in zip(value['cases'],expected_cases,commands):
                        assert command['exit_code']==0 and 'ANV_PUBLICATION_MATRIX_CASE='+case in command['argv']
                        stdout = command['stdout'].encode();assert sha(stdout)==command['stdout_sha256'] and len(stdout)==command['stdout_bytes']
                        parsed,seconds = matrix['parse_case'](stdout,case,image,tx,binding)
                        assert parsed==row and seconds==report['publication_case_seconds'][case]
                    assert json.loads(z.read('publication-checkpoint.json'))==matrix['checkpoint'](commit,arch,shard,value['cases'],'')
                    observation.update(cases=expected_cases,case_seconds=report['publication_case_seconds'])
                else:
                    unmanaged = json.loads(z.read('backend-out/discovery.json'));life = json.loads(z.read('service-lifecycle-out/lifecycle.json'))
                    assert unmanaged['source_commit']==commit and unmanaged['qualification_pass'] is True and life['qualification_pass'] is True
                    assert all(v is True for v in life['checks'].values()) and life['production_workspace_admission'] is False
                observation['report_sha256']=sha(raw)
                saved = EVIDENCE/('111-'+item['name']+'-'+event+'-actual.json.gz')
            observation['report_path']=str(saved.relative_to(ROOT))
            if RECORD:saved.write_bytes(gzip.compress(raw,mtime=0))
            else:assert gzip.decompress(saved.read_bytes())==raw
            observation['report_gzip_sha256']=sha(saved.read_bytes())
            observations.append(observation)
    assert len(observations)==18 and sum(len(x.get('cases',[])) for x in observations)==64
    if RECORD:
        proof.update(observations=observations,binary_checksums={n:sha(v) for n,v in reference.items()},
                     full_git_tree=tree,pr_merge_commit_sha256=sha(merge_bytes),verified_zip_count=20,
                     actual_scoped_publication_cases=64)
        (EVIDENCE/'112-publication-artifacts.json').write_text(json.dumps(proof,indent=2)+'\n')
    else:
        assert observations==proof['observations'] and proof['verified_zip_count']==20 and proof['actual_scoped_publication_cases']==64
        assert proof['binary_checksums']=={n:sha(v) for n,v in reference.items()}
print('PASS20 ZIP digests/exact Git archives/six native test-build pairs/cross-run binaries/4baseline and8scoped publication shards(64cases); full release BLOCKED')
