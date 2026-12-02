import ast,json,sys
from pathlib import Path
from types import SimpleNamespace
m=json.loads(Path('/workspace/scratch/anv-backend-pty-resize-hashes-368bbc9.json').read_text());root=Path(m['snapshot']);tree=ast.parse((root/'harness/workspace_pty.py').read_text());session=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='session')
# The exact resize deadline/next-query assignments and while loop.
found=None
for parent in ast.walk(session):
 for _,value in ast.iter_fields(parent):
  if isinstance(value,list):
   for i,node in enumerate(value):
    if isinstance(node,ast.While) and any(isinstance(v,ast.Constant) and v.value==b'ANV_PTY_SIZE=40,100' for v in ast.walk(node.test)):found=value[i-2:i+1]
assert found and len(found)==3
code=compile(ast.fix_missing_locations(ast.Module(body=found,type_ignores=[])),'exact-paced-resize-loop','exec');results={}
for mode,arrival,busy in [('busy-success',.7,True),('busy-timeout',None,True),('idle-timeout',None,False),('near-deadline-success',4.97,True),('late-result',5.01,True)]:
 class Clock:
  value=100.0;last=100.0
  def monotonic(self):self.last=self.value;self.value+=.001;return self.last
 clock=Clock();data=bytearray();writes=[];pump_calls=[]
 def write(fd,value):assert fd==10 and value==b'size\n';writes.append(clock.last)
 def pump(delay):
  assert 0<=delay<=.1;pump_calls.append(delay)
  if not busy:clock.value+=delay
  if arrival is not None and clock.value>=100+arrival:data.extend(b'ANV_PTY_SIZE=40,100')
 ns={'time':clock,'data':data,'master':10,'os':SimpleNamespace(write=write),'resize_queries':0,'pump':pump}
 try:exec(code,ns)
 except AssertionError as e:error=str(e)
 else:error=None
 assert len(writes)<=21 and all(b-a>=.249 for a,b in zip(writes,writes[1:]))
 if arrival is not None and arrival<5:assert error is None
 else:assert error=='guest resize never observed'
 assert clock.value<=105.105  # existing100ms pump quantum, unchanged5s deadline
 results[mode]={'queries':len(writes),'pump_calls':len(pump_calls),'elapsed':round(clock.value-100,4),'error':error}
# Source result/CLI-return guards, excluding unrelated patch-application mechanics.
assignment=next(n for n in ast.walk(session) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='expected_success' for t in n.targets))
branch=next(n for n in ast.walk(session) if isinstance(n,ast.If) and isinstance(n.test,ast.Name) and n.test.id=='expected_success')
guard=ast.If(test=branch.test,body=branch.body[:3],orelse=branch.orelse)
code=compile(ast.fix_missing_locations(ast.Module(body=[assignment,guard],type_ignores=[])),'exact-client-outcome-guards','exec')
checks=[('client-zero',0,True,True,True),('client-1',1,False,True,True),('client-17',17,False,True,True),('client-125',125,False,True,True),('client-signal',-15,False,True,True),('nonzero-patch',17,True,True,False),('zero-no-patch',0,False,True,False),('zero-no-status-disclosure',0,True,False,False)]
for mode,status,patch,disclose,wanted in checks:
 data=b'PTY session ended; patch exported for review (guest exit status unverified)' if disclose else b'completed'
 ns={'program':'work-pty','action':'detach','process':SimpleNamespace(returncode=status),'patch':SimpleNamespace(is_file=lambda:patch,exists=lambda:patch),'data':data,'diagnostics':b'read escape sequence'}
 try:exec(code,ns)
 except AssertionError:accepted=False
 else:accepted=True
 assert accepted is wanted;results[mode]={'accepted':accepted,'snapshot_outcome':ns['expected_success']}
# Actual prefixed projected dispatch; no external process runs.
fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='command');ns={'a':SimpleNamespace(binary='anv',runtime_state='/synthetic/runtime',public='pub',signed='signed',signed_digest='signed-digest',legacy='legacy',legacy_digest='legacy-digest',image='sha256:synthetic')};exec(compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),'command-dispatch','exec'),ns)
assert ns['command']('patch','work-pty',True)==['anv','--runtime-state','/synthetic/runtime','project-work-pty','pub','signed','signed-digest','sha256:synthetic','patch','/probe','work-pty']
assert ns['command']('patch','work-pty',False)[1]=='work-pty'
results['projected-runtime-prefix']={'present':True}
print(json.dumps(results,indent=2))
