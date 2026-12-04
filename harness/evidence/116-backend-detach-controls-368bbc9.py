import ast,copy,json,re,time
from pathlib import Path
from types import SimpleNamespace
m=json.loads(Path('/workspace/scratch/anv-backend-pty-resize-hashes-368bbc9.json').read_text());tree=ast.parse((Path(m['snapshot'])/'harness/workspace_pty.py').read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='session')
block=next(n for n in ast.walk(fn) if isinstance(n,ast.If) and n.body and isinstance(n.body[0],ast.Assign) and any(isinstance(t,ast.Name) and t.id=='raw' for t in n.body[0].targets))
code=compile(ast.fix_missing_locations(ast.Module(body=[block],type_ignores=[])),'detach-event-observer','exec')
cid='a'*64;eid='b'*64
base=[{'Type':'container','Action':'pause','Actor':{'ID':cid,'Attributes':{}},'timeNano':10},{'Type':'container','Action':'pause','Actor':{'ID':cid,'Attributes':{}},'timeNano':20},{'Type':'container','Action':'exec_die','Actor':{'ID':cid,'Attributes':{'execID':eid}},'timeNano':30}]
changes={
 'valid':lambda e:None,
 'wrong-container':lambda e:e[2]['Actor'].update(ID='c'*64),
 'wrong-type':lambda e:e[2].update(Type='volume'),
 'float-time':lambda e:e[2].update(timeNano=30.0),
 'bool-time':lambda e:e[2].update(timeNano=True),
 'zero-time':lambda e:e[2].update(timeNano=0),
 'death-before-final-pause':lambda e:e[2].update(timeNano=15),
 'duplicate-exact-death':lambda e:e.append(copy.deepcopy(e[2])),
 'missing-exec-id':lambda e:e[2]['Actor']['Attributes'].clear(),
 'wrong-exec-id':lambda e:e[2]['Actor']['Attributes'].update(execID='d'*64),
 'missing-pause':lambda e:e.__delitem__(slice(0,2)),
}
results={}
for snapshot in [True,False]:
 for mode,change in changes.items():
  events=copy.deepcopy(base);change(events)
  ns={'action':'detach','expected_success':snapshot,'container':cid,'guest_exec':eid,'event_since':'1','time':SimpleNamespace(time=lambda:100),'call':lambda *a:SimpleNamespace(stdout=b'\n'.join(json.dumps(e).encode() for e in events)),'dc':[],'json':json}
  try:exec(code,ns)
  except (AssertionError,TypeError,KeyError,ValueError):accepted=False
  else:accepted=True
  wanted=mode=='valid' or not snapshot and mode in ['death-before-final-pause','missing-pause']
  assert accepted is wanted;results[('snapshot-' if snapshot else 'abort-')+mode]=accepted
# Exact active CID/ExecID admission predicates from the preceding live observer.
gates=[]
for n in ast.walk(fn):
 if isinstance(n,ast.Assert):
  text=ast.unparse(n.test)
  if ('re.fullmatch' in text and 'container' in text and 'active' not in text) or ('type(active)' in text and 're.fullmatch' in text):gates.append(n)
assert len(gates)==2
code=compile(ast.fix_missing_locations(ast.Module(body=gates,type_ignores=[])),'live-active-exec-gates','exec')
for mode,c,active in [('valid',cid,[eid]),('bad-cid','not-a-cid',[eid]),('bad-exec',cid,['short']),('null-exec',cid,[None]),('empty-exec',cid,[])]:
 try:exec(code,{'container':c,'active':active,'re':re})
 except (AssertionError,TypeError):accepted=False
 else:accepted=True
 assert accepted is (mode=='valid');results['active-'+mode]=accepted
print(json.dumps(results,indent=2))
