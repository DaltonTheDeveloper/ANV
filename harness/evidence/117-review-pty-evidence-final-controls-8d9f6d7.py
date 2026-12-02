import ast,copy,hashlib,json,re,zipfile
from pathlib import Path
from types import SimpleNamespace
scratch=Path('/workspace/scratch');source=scratch/'anv-backend-118-validator-final-8d9f6d7.py.txt'
ns={'hashlib':hashlib,'json':json,'re':re,'SOURCE':'8d9f6d731e4240fd1277055c197652a2fa6609b0'}
nodes=[n for n in ast.parse(source.read_bytes()).body if isinstance(n,ast.FunctionDef) and n.name in ['sha','pty_report']];exec(compile(ast.Module(body=nodes,type_ignores=[]),'isolated-initial-pty-validator','exec'),ns)
item=json.loads((scratch/'anv-pty-8d9f6d7-downloads.json').read_text())[0]
with zipfile.ZipFile(item['local_path']) as z:files={n:z.read(n) for n in z.namelist()}
original=json.loads(files['pty.json'])
class Z:
 def __init__(self,row):self.files=dict(files,**{'pty.json':json.dumps(row).encode()})
 def read(self,name):return self.files[name]
 def namelist(self):return list(self.files)
def accepted(change):
 row=copy.deepcopy(original);change(row)
 try:ns['pty_report'](Z(row),'amd64')
 except (AssertionError,ValueError,TypeError,KeyError,IndexError):return False
 return True
changes={
 'contradictory-pipe-failure':lambda r:r.update(pipe_failure={'error_type':'AssertionError','message':'unexpectedcreate'}),
 'boolean-query-count':lambda r:r['cases'][0].update(resize_queries=True),
 'float-query-count':lambda r:r['cases'][0].update(resize_queries=2.0),
 'float-exit-zero':lambda r:r['cases'][0].update(exit_code=0.0),
 'integer-projection-flags':lambda r:r['cases'][1].update(projected=1,runtime_state_enabled=1),
 'wrong-action':lambda r:r['cases'][2].update(action='edit'),
 'unsafe-refusal-before-export':lambda r:r['cases'][6].update(diagnostics='ANV: guard refused: PTY requires foreground terminal'),
}
results={name:accepted(change) for name,change in changes.items()}
assert not any(results.values())

more={
 'no-restoration':lambda r:r['cases'][0].update(original_termios_restored=False),
 'no-cleanup':lambda r:r['cases'][0].update(exact_resource_sets_restored=False),
 'guest-status-overclaim':lambda r:r['cases'][0].update(guest_exit_status_verified=True),
 'boolean-observer-bytes':lambda r:r['pipe_refusal'].update(observer_bytes=True),
 'boolean-event-index':lambda r:r['pipe_refusal']['positive_event_controls'][0].update(event_index=False),
 'boolean-partial-count':lambda r:r['pipe_refusal'].update(partial_event_bytes=False),
 'missing-control':lambda r:r['pipe_refusal']['positive_event_controls'].pop(),
 'missing-case':lambda r:r['cases'].pop(),
 'wrong-architecture':lambda r:r['host'].update(machine='aarch64'),
 'failed-qualification':lambda r:r.update(qualification_pass=False),
 'cleanup-error':lambda r:r.update(fixture_cleanup_errors=[{'error':'synthetic'}]),
}
for name,change in more.items():results[name]=accepted(change);assert not results[name]
# Non-vacuous zero-detach conditional: start is the exact original target event,
# with an added later final pause. This is SYNTHETIC, not an observed CLI result.
def zero_files(final_pause):
 r=copy.deepcopy(original);row=r['cases'][2]
 row.update(exit_code=0,patch_exported=True,session_outcome='snapshot_for_review',diagnostics='')
 row['terminal_output']+='PTY session ended; patch exported for review (guest exit status unverified)\n';row['stdout_sha256']=ns['sha'](row['terminal_output'].encode())
 if final_pause:
  start=next(e for e in row['detach_events'] if e['Action']=='exec_start: /probe work-pty' and e['Actor']['Attributes'].get('execID')==row['detached_execution_id'])
  pause=copy.deepcopy(next(e for e in row['detach_events'] if e['Action']=='pause'));pause['timeNano']=start['timeNano']+1
  row['detach_events'].insert(row['detach_events'].index(start)+1,pause)
 f=dict(files);f['pty.json']=json.dumps(r).encode()
 f['detach-live.patch']=b'--- a/greeting.go\n+++ b/greeting.go\n@@ -1,3 +1,3 @@\n-package greeting\n-\n-func Greeting() string { return "before" }\n+package greeting\n+\n+func Greeting() string { return "detached" }\n'
 f['detach-live-manual-apply/greeting.go']=b'package greeting\n\nfunc Greeting() string { return "detached" }\n'
 return f
class RawZ:
 def __init__(self,f):self.files=f
 def read(self,n):return self.files[n]
 def namelist(self):return list(self.files)
for mode,final,want in [('zero-preflight-only',False,False),('zero-valid-final-pause',True,True)]:
 try:ns['pty_report'](RawZ(zero_files(final)),'amd64')
 except (AssertionError,KeyError,TypeError,ValueError):ok=False
 else:ok=True
 assert ok is want;results[mode]=ok
# Exact15artifactroles, no duplicate IDs or substituted/missing role.
tree=ast.parse(source.read_bytes());runs=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='RUNS' for t in n.targets));targets=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='targets' for t in n.targets));expected=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='expected' for t in n.targets));loop=next(n for n in tree.body if isinstance(n,ast.For) and isinstance(n.target,ast.Tuple) and any(isinstance(t,ast.Name) and t.id=='rid' for t in n.target.elts))
shape={};exec(compile(ast.Module(body=[runs,targets,expected,loop],type_ignores=[]),'exact15roles','exec'),shape)
assert len(shape['expected'])==15
assert len(set(shape['expected']))==15
import collections
assertions=[n for n in tree.body if isinstance(n,ast.Assert) and 'items' in ast.unparse(n.test)][:2]
assert len(assertions)==2
code=compile(ast.Module(body=assertions,type_ignores=[]),'exact15cardinality','exec');valid=[dict(run_id=rid,name=name,id=i+1) for i,(rid,name) in enumerate(shape['expected'])]
for mode,change in [('valid',lambda i:None),('missing',lambda i:i.pop()),('duplicate-id',lambda i:i[1].update(id=i[0]['id'])),('duplicate-role',lambda i:i[1].update(run_id=i[0]['run_id'],name=i[0]['name'])),('wrong-run',lambda i:i[0].update(run_id=0))]:
 value=copy.deepcopy(valid);change(value)
 try:exec(code,dict(items=value,expected=shape['expected'],collections=collections))
 except AssertionError:ok=False
 else:ok=True
 assert ok is (mode=='valid');results['artifact-'+mode]=ok
# Both original native reports pass, preserving their distinct build hashes.
positive=[]
for item in json.loads((scratch/'anv-pty-8d9f6d7-downloads.json').read_text()):
 with Path(item['local_path']).open('rb') as stream:assert 'sha256:'+hashlib.file_digest(stream,'sha256').hexdigest()==item['digest']
 with zipfile.ZipFile(item['local_path']) as z:
  raw,row=ns['pty_report'](z,item['name'].removeprefix('pty-workspace-'))
 positive.append({'artifact_id':item['id'],'run_id':item['run_id'],'name':item['name'],'zip_digest':item['digest'],'report_sha256':ns['sha'](raw),'cases':len(row['cases']),'restored_and_clean':all(r['original_termios_restored'] and r['exact_resource_sets_restored'] for r in row['cases']),'detach_exit_code':row['cases'][2]['exit_code'],'detach_patch':row['cases'][2]['patch_exported'],'signed_runtime_state':row['cases'][1]['runtime_state_enabled'],'tested_development_binary_sha256':row['runtime']['binary_sha256']})
print(json.dumps({'refusal_and_conditional_controls':results,'actual_reports':positive},indent=2))
(scratch/'anv-backend-pty-evidence-results-8d9f6d7.json').write_text(json.dumps({'controls':results,'actual_reports':positive},indent=2)+'\n')
