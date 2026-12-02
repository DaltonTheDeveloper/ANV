"""Source-bound development artifact replay. Never release qualification.

Producer: python3 SCRIPT ZIP_DIRECTORY --record DOWNLOAD_INDEX
Replay:   python3 harness/evidence/118-verify-artifacts.py ZIP_DIRECTORY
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
ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT/'harness/evidence'
ZIPS = Path(sys.argv[1])
SOURCE = '8d9f6d731e4240fd1277055c197652a2fa6609b0'
RUNS = {46933264020:('push','native-core'),46933264017:('push','backend-discovery'),
        46933264039:('push','publication-matrix'),46933264095:('push','pty-workspace')}
RECORD = '--record' in sys.argv
if RECORD:
    items = json.loads(Path(sys.argv[sys.argv.index('--record')+1]).read_text())
    proof = dict(classification='SCOPED_DEVELOPMENT_COMPONENT_ONLY',source_commit=SOURCE,
                 full_product_completion=False,full_fault_matrix_qualified=False,
                 action_barrier=False,provider_recovery=False,public_podman_work_admission=False,
                 artifacts=[{k:x[k] for k in ['run_id','id','name','digest']} for x in items],observations=[])
else:
    proof = json.loads((EVIDENCE/'118-pty-artifacts.json').read_text())
    assert proof['source_commit']==SOURCE
    assert proof['classification']=='SCOPED_DEVELOPMENT_COMPONENT_ONLY'
    assert all(proof[k] is False for k in ['full_product_completion','full_fault_matrix_qualified','action_barrier','provider_recovery','public_podman_work_admission'])
    items = proof['artifacts']


def sha(raw): return hashlib.sha256(raw).hexdigest()


def git_blob(name):
    return subprocess.check_output(['git','show',SOURCE+':'+name],cwd=ROOT)


def definitions(raw, names, namespace):
    parsed = ast.parse(raw)
    nodes = [n for n in parsed.body if isinstance(n,ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes}==set(names)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<pinned-source-definitions>','exec'),namespace)


previous = json.loads(git_blob('harness/evidence/112-publication-artifacts.json'))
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
    elif workflow=='publication-matrix':expected.extend((rid,'publication-'+arch+'-'+shard) for arch in ['amd64','arm64'] for shard in ['exec','phase'])
    else:expected.extend((rid,'pty-workspace-'+arch) for arch in ['amd64','arm64'])
assert len(items)==15 and len({x['id'] for x in items})==15
assert collections.Counter((x['run_id'],x['name']) for x in items)==collections.Counter(expected)
tree = subprocess.check_output(['git','rev-parse',SOURCE+'^{tree}'],cwd=ROOT,text=True).strip()
if not RECORD:assert tree==proof['full_git_tree']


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


def pty_report(z, arch):
    raw = z.read('pty.json');report = json.loads(raw)
    assert report['source_commit']==SOURCE and report['classification']=='ACTUAL_LINUX_DOCKER_PTY_SESSION_ONLY'
    assert report['qualification_pass'] is True and report['full_product_completion'] is False
    assert report['guest_exit_status_verified'] is False and 'failure' not in report and 'pipe_failure' not in report and not report.get('fixture_cleanup_errors')
    assert report['host']['system']=='Linux' and report['host']['machine']=={'amd64':'x86_64','arm64':'aarch64'}[arch]
    runtime=report['runtime'];assert re.fullmatch('sha256:[a-f0-9]{64}',runtime['image_id'])
    assert re.fullmatch('[a-f0-9]{64}',runtime['binary_sha256'])
    for side in ['Client','Server']:
        assert runtime['docker_version'][side]['Os']=='linux' and runtime['docker_version'][side]['Arch']==arch
    pipe=report['pipe_refusal'];assert pipe['refused_before_allocation_observation'] is True
    events=pipe['events'];controls=pipe['positive_event_controls'];assert len(controls)==2
    ids=[c['id'] for c in controls];assert len(set(ids))==2
    begin,end=pipe['bracket_start'],pipe['bracket_end'];assert type(begin) is type(end) is int and 0<begin<end<=len(events)
    for c in controls:
        assert type(c['event_index']) is int
        assert re.fullmatch('anv-pty-observer-[a-f0-9]{32}',c['id'])
        e=c['event'];assert events[c['event_index']]==e
        assert e['Type']=='volume' and e['Action']=='create' and e['Actor']['ID']==c['id']
        assert type(e['timeNano']) is int and e['timeNano']>0
    assert controls[0]['event_index']<begin<=controls[1]['event_index']<end
    assert not pipe['observed_workspace_create_events']
    assert not [e for e in events[begin:end] if e.get('Action')=='create' and e.get('Actor',{}).get('ID') not in ids]
    assert type(pipe['partial_event_bytes']) is int and pipe['partial_event_bytes']==0
    assert type(pipe['observer_bytes']) is int and 0<pipe['observer_bytes']<=1024*1024
    names=['legacy-edit','signed-edit','detach-live','external-cancel','client-nonzero','stdin-eof','link-refused','oversize-refused']
    assert [r['case'] for r in report['cases']]==names
    for row in report['cases']:
        name=row['case'];out=row['terminal_output'];diagnostics=row['diagnostics']
        assert type(row['exit_code']) is int and type(row['resize_queries']) is int
        assert type(row['runtime_state_enabled']) is bool and type(row['projected']) is bool
        expected_action={'legacy-edit':'edit','signed-edit':'edit','detach-live':'detach','external-cancel':'cancel',
                         'client-nonzero':'fail','stdin-eof':'eof','link-refused':'unsafe-export','oversize-refused':'unsafe-export'}[name]
        assert row['action']==expected_action
        assert sha(out.encode())==row['stdout_sha256']
        assert row['original_termios_restored'] is True and row['exact_resource_sets_restored'] is True
        assert row['guest_exit_status_verified'] is False and row['runtime_state_enabled']==(name=='signed-edit')
        assert row['projected']==(name=='signed-edit') and 'agent exit status' not in out
        if name not in ['link-refused','oversize-refused']:
            for marker in ['ANV_PTY_READY','ANV_PTY_GUEST_STDERR','ANV_PTY_ARCH='+arch,'ANV_PTY_SIZE=24,80','ANV_PTY_SIZE=40,100']:
                assert marker in out
            assert 'ANV_PTY_GUEST_STDERR' not in diagnostics and 1<=row['resize_queries']<=21
        else:
            assert row['resize_queries']==0
            phase={'link-refused':'workspace output validation','oversize-refused':'workspace output copy'}[name]
            assert diagnostics=='ANV: guard refused: '+phase+'\n'
        snapshot=name in ['legacy-edit','signed-edit'] or name=='detach-live' and row['exit_code']==0
        assert row['patch_exported'] is snapshot
        assert row['session_outcome']==('snapshot_for_review' if snapshot else 'refused_without_patch')
        if snapshot:
            assert row['exit_code']==0 and 'PTY session ended; patch exported for review (guest exit status unverified)' in out
            after='detached' if name=='detach-live' else 'after'
            expected=('--- a/greeting.go\n+++ b/greeting.go\n@@ -1,3 +1,3 @@\n-package greeting\n-\n-func Greeting() string { return "before" }\n+package greeting\n+\n+func Greeting() string { return "'+after+'" }\n').encode()
            assert z.read(name+'.patch')==expected
            assert z.read(name+'-manual-apply/greeting.go')==('package greeting\n\nfunc Greeting() string { return "'+after+'" }\n').encode()
            if name!='detach-live':
                for marker in ['ANV_PTY_GUEST_INTERRUPT','ANV_PTY_SUBPROCESS','ANV_PTY_EDIT_TEST_DONE']:assert marker in out
        else:assert row['exit_code']!=0 and name+'.patch' not in z.namelist()
        if name=='detach-live':
            assert 'ANV_PTY_LIVE_BEFORE_DETACH' in out and re.fullmatch('[a-f0-9]{64}',row['detached_execution_id'])
            ev=row['detach_events'];assert ev
            containers={e['Actor']['ID'] for e in ev};assert len(containers)==1 and re.fullmatch('[a-f0-9]{64}',next(iter(containers)))
            assert all(e['Type']=='container' and type(e['timeNano']) is int and e['timeNano']>0 for e in ev)
            deaths=[e['timeNano'] for e in ev if e.get('Action')=='exec_die' and e.get('Actor',{}).get('Attributes',{}).get('execID')==row['detached_execution_id']]
            assert len(deaths)==1
            if snapshot:
                starts=[e['timeNano'] for e in ev if e.get('Action')=='exec_start: /probe work-pty' and e.get('Actor',{}).get('Attributes',{}).get('execID')==row['detached_execution_id']]
                pauses=[e['timeNano'] for e in ev if e.get('Action')=='pause']
                assert len(starts)==1 and pauses and starts[0]<max(pauses)<deaths[0]
    assert report['original_source_unchanged'] is True and report['signed_original_source_unchanged'] is True
    expected_names={'pty.json'}
    for r in report['cases']:
        if r['patch_exported']:expected_names.update([r['case']+'.patch',r['case']+'-manual-apply/greeting.go'])
    assert set(z.namelist())==expected_names
    return raw,report


with tempfile.TemporaryDirectory(prefix='anv-publication-source-') as directory:
    repo = Path(directory)/'repo'
    subprocess.run(['git','clone','--quiet','--shared','--no-checkout',str(ROOT),str(repo)],check=True)
    subprocess.run(['git','-C',str(repo),'update-ref','--no-deref','HEAD',SOURCE],check=True)

    source_cache=set()
    def exact(z,prefix,commit):
        raw=z.read(prefix+'anv-source.tar.gz');key=(sha(raw),commit)
        if key in source_cache:return
        path = Path(directory)/'source.tar.gz'
        path.write_bytes(raw)
        source_checks['verify_source'](path,commit,repo)
        source_cache.add(key)

    reference = {}
    for item in items:
        if item['name']!='anv-six-native-development-candidate':continue
        event,_ = RUNS[item['run_id']];commit = SOURCE
        with archive(item) as z:
            assert sums(z)==set(z.namelist())-{'SHA256SUMS'}
            assert z.read('SOURCE_COMMIT').decode().strip()==commit
            exact(z,'',commit)
            provenance=json.loads(z.read('NATIVE_PROVENANCE.json'))
            assert provenance['classification']=='DEVELOPMENT_NATIVE_CORE_ONLY' and provenance['source_commit']==SOURCE
            assert provenance['full_product_completion'] is False and provenance['publication_authorized'] is False
            assert {r['target'] for r in provenance['targets']}=={t.replace('-','/') for t in targets}
            binaries = {name:z.read(name) for name in previous['binary_checksums']}
            if reference:assert binaries==reference
            else:reference=binaries
    assert len(reference)==6
    observations = []
    for item in items:
        event,workflow = RUNS[item['run_id']];commit = SOURCE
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
                required = list(next(r['required_native_tests'] for r in previous['observations'] if r['name']=='native-core-'+target))
                required += ['TestPTYCLISelectionAndProjection','TestWorkPTYRequiresOwnerTerminal']
                if target.startswith('linux-'):required.append('TestWorkPTYNativeTerminalCustody')
                assert all('--- PASS: '+name+' (' in tests[0]['stdout'] for name in required)
                if target.startswith('linux-'):
                    for mode in ['normal','nested','borrowed-close','owned-close','no-control','other-output','nonblocking','resize-refresh']:
                        assert '--- PASS: TestWorkPTYNativeTerminalCustody/'+mode+' (' in tests[0]['stdout']
                assert 'differential_created_cases=3355' in tests[0]['stdout']
                for stage in ['before-open','created','partial','complete-unsynced','file-synced','file-closed','directory-synced','published']:
                    assert '--- PASS: TestV2NativeStartProcessDeathBoundaries/'+stage+' (' in tests[0]['stdout']
                assert report['two_clean_native_builds_identical'] is True and report['workspace_journal_native_storage_lease_and_cli_verified'] is True
                assert report['install_uninstall_and_tamper_refusal_verified'] is True and report['migration_archive_lifecycle_and_signed_projection_verified'] is True
                linked=next(r for r in provenance['targets'] if r['target']==report['target'])
                assert linked['candidate_sha256']==report['candidate_sha256']==sha(reference[name]) and linked['report_sha256']==sha(raw)
                for prefix in ['build-a/','build-b/']:
                    named=sums(z,prefix)
                    assert named=={n.removeprefix(prefix) for n in z.namelist() if n.startswith(prefix)}-{'SHA256SUMS'}
                    assert z.read(prefix+'SOURCE_COMMIT').decode().strip()==SOURCE
                    exact(z,prefix,SOURCE);assert z.read(prefix+name)==reference[name]
                for member in [n.removeprefix('build-a/') for n in z.namelist() if n.startswith('build-a/')]:
                    assert z.read('build-a/'+member)==z.read('build-b/'+member)
                assert z.read('anv'+('.exe' if target.startswith('windows-') else ''))==reference[name]
                if target.startswith('linux-'):
                    cross=json.loads(z.read('migration-cross-filesystem.json'))
                    assert cross['source_commit']==SOURCE and cross['binary_sha256']==sha(reference[name])
                    assert cross['source_checkout_clean'] is True and cross['driver_sha256']==sha(git_blob('harness/migration_filesystems.py'))
                    assert all(cross[k] is True for k in ['different_filesystems_verified','original_bytes_identity_mode_mtime_preserved','readable_original_projection_refused','real_kernel_write_failure_preserves_original_and_no_completion'])
                observation.update(report_sha256=sha(raw),required_native_tests=required,binary_sha256=sha(reference[name]))
                saved = EVIDENCE/('118-native-'+target+'.json.gz')
            elif workflow=='pty-workspace':
                arch=item['name'].removeprefix('pty-workspace-');raw,report=pty_report(z,arch)
                observation.update(report_sha256=sha(raw),cases=[r['case'] for r in report['cases']],
                                   runtime=report['runtime'],case_outcomes=[{k:r[k] for k in ['case','exit_code','session_outcome','resize_queries','runtime_state_enabled']} for r in report['cases']],
                                   tested_build_scope='harness development build recipe; no byte-equivalence claim with native packaged candidate')
                saved=EVIDENCE/('117-'+item['name']+'-actual.json.gz')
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
                saved = EVIDENCE/('117-'+item['name']+'-'+event+'-actual.json.gz')
            observation['report_path']=str(saved.relative_to(ROOT))
            if RECORD:saved.write_bytes(gzip.compress(raw,mtime=0))
            else:assert gzip.decompress(saved.read_bytes())==raw
            observation['report_gzip_sha256']=sha(saved.read_bytes())
            observations.append(observation)
    assert len(observations)==14 and sum(len(x.get('cases',[])) for x in observations if not x['name'].startswith('pty-workspace-'))==32
    if RECORD:
        proof.update(observations=observations,binary_checksums={n:sha(v) for n,v in reference.items()},
                     full_git_tree=tree,verified_zip_count=15,verifier_sha256=sha(Path(__file__).read_bytes()),
                     actual_scoped_publication_cases=32,actual_pty_cases=16)
        (EVIDENCE/'118-pty-artifacts.json').write_text(json.dumps(proof,indent=2)+'\n')
    else:
        assert sha(Path(__file__).read_bytes())==proof['verifier_sha256']
        assert observations==proof['observations'] and proof['verified_zip_count']==15 and proof['actual_scoped_publication_cases']==32 and proof['actual_pty_cases']==16
        assert proof['binary_checksums']=={n:sha(v) for n,v in reference.items()}
print('PASS15 ZIP digests/exact Git archives/six native build pairs/2baseline and4publication shards(32cases)/16actual Linux Docker PTY cases; full release BLOCKED')
