import ast,copy,errno,hashlib,json,signal,subprocess,sys,termios,tempfile
from pathlib import Path
from types import SimpleNamespace
m=json.loads(Path('/workspace/scratch/anv-backend-pty-resize-hashes-368bbc9.json').read_text());source=Path(m['snapshot'])/'harness/workspace_pty.py'
fn=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='session')
code=compile(ast.fix_missing_locations(ast.Module(body=[fn],type_ignores=[])),'final-isolated-session','exec')
def run(mode):
 original=[1,2,[b'x']];reads={10:0,12:0};closed=[];repairs=[];stderr_closed=[];state_calls=0;resource_calls=0
 class Selection:
  def __init__(self):self.keys={}
  def register(self,fd,event,data):
   key=fd if type(fd) is int else 12;self.keys[key]=SimpleNamespace(fd=key,data=data)
  def select(self,seconds):return [(v,None) for v in list(self.keys.values())]
  def unregister(self,fd):self.keys.pop(fd,None)
  def close(self):self.keys.clear()
 class Stderr:
  def close(self):stderr_closed.append(True)
 class Process:
  returncode=1;stderr=Stderr()
  def poll(self):return self.returncode
  def send_signal(self,sig):pass
  def wait(self,timeout=None):return self.returncode
 def read(fd,size):
  reads[fd]+=1
  return (b'synthetic terminal before cleanup failure' if fd==10 else b'synthetic diagnostic before cleanup failure') if reads[fd]==1 else b''
 def state(fd):
  nonlocal state_calls
  state_calls+=1
  if mode=='termios-observation-error' and state_calls>=3:raise termios.error(5,'synthetic tcgetattr failure')
  return copy.deepcopy(original)
 def repair(*args):
  repairs.append(True)
  if mode in ['repair-error','cleanup-only-error']:raise termios.error(5,'synthetic repair failure')
 def close(fd):
  closed.append(fd)
  if mode=='close-error' and fd==10:raise OSError('synthetic descriptor close failure')
 def resources():
  nonlocal resource_calls
  resource_calls+=1
  return {'containers':[] if resource_calls==1 or mode in ['valid-negative','cleanup-only-error'] else ['synthetic-leftover'],'volumes':[]}
 report={'cases':[],'qualification_pass':False}
 with tempfile.TemporaryDirectory(prefix='anv-pty-no-provider-final-',dir='/workspace/scratch') as temporary:
  ns={'output':Path(temporary),'resources':resources,'time':SimpleNamespace(time=lambda:100,monotonic=lambda:100),'os':SimpleNamespace(openpty=lambda:(10,11),read=read,close=close),'size':lambda *x:None,'termios':SimpleNamespace(tcgetattr=state,tcsetattr=repair,TCSANOW=0,error=termios.error),'selectors':SimpleNamespace(DefaultSelector=Selection,EVENT_READ=1),'subprocess':SimpleNamespace(Popen=lambda *a,**k:Process(),PIPE=-1,TimeoutExpired=subprocess.TimeoutExpired),'command':lambda *a:[],'env':{},'report':report,'errno':errno,'signal':signal,'native_arch':'amd64','hashlib':hashlib,'sys':sys}
  exec(code,ns)
  try:ns['session']('synthetic-resources-remain',program='work-link',action='unsafe-export')
  except BaseException as e:error=type(e).__name__
  else:error=None
 assert closed==[10,11] and stderr_closed==[True]
 if mode=='valid-negative':assert error is None and len(report['cases'])==1
 elif mode=='cleanup-only-error':assert error=='RuntimeError' and report['fixture_cleanup_errors']
 else:
  assert error=='AssertionError' and report['failure']['error_type']=='AssertionError'
  assert 'after_process_reap_before_fixture_repair' in report['failure']
  assert b'synthetic terminal' in report['failure']['terminal_output'].encode()
  if mode=='termios-observation-error':assert report['failure']['before_fixture_repair']['observation_error_type']=='error'
  if mode in ['repair-error','close-error']:assert report['fixture_cleanup_errors']
 return {'exception_type':error,'failure_preserved':'failure' in report,'fds_closed':closed,'stderr_closed':bool(stderr_closed),'cleanup_errors':bool(report.get('fixture_cleanup_errors')),'post_reap_observed':'after_process_reap_before_fixture_repair' in report.get('failure',{})}
print(json.dumps({mode:run(mode) for mode in ['valid-negative','body-error','termios-observation-error','repair-error','close-error','cleanup-only-error']},indent=2))
