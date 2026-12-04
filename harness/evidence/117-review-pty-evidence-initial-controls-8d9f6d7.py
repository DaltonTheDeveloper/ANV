import ast,copy,hashlib,json,re,zipfile
from pathlib import Path
from types import SimpleNamespace
scratch=Path('/workspace/scratch');source=scratch/'anv-backend-118-validator-initial-8d9f6d7.py.txt'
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
assert all(results.values());print(json.dumps(results,indent=2))
