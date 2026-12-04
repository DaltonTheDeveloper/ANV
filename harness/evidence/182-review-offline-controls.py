from pathlib import Path
import importlib.util,json,os,tempfile
from unittest import mock
root=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('reviewed_diagnostics',root/'intermediate/harness/remote_diagnostics.py');d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
results={}
with tempfile.TemporaryDirectory(prefix='anv182-owned-controls-') as t:
 base=Path(t);state=base/'state';private=base/'private';state.mkdir(mode=0o700);private.mkdir(mode=0o700);child=state/('remote-'+'1'*32);child.mkdir(mode=0o700)
 name='2'*32+'.podman-v2.000.json';f=child/name;f.write_bytes(b'{"kind":"intent"}');f.chmod(0o600)
 parent=os.open(child,os.O_RDONLY|os.O_DIRECTORY);opened=[];real_open=os.open
 def record_open(*a,**kw):
  fd=real_open(*a,**kw);opened.append(fd);return fd
 try:
  with mock.patch.object(d.os,'open',side_effect=record_open),mock.patch.object(d.os,'fdopen',side_effect=OSError('synthetic fdopen failure')):
   try:d._read(parent,name,20480)
   except OSError:pass
  leaked=[]
  for fd in opened:
   try:os.fstat(fd);leaked.append(fd)
   except OSError:pass
  results['fdopen_failure']={'opened':len(opened),'raw_fds_left_open':len(leaked)}
  for fd in leaked:os.close(fd)
 finally:os.close(parent)
 # Every read is valid and complete, then a simulated post-read metadata
 # refusal occurs. This exercises the caller's failed-read accounting.
 f.unlink();raw=b'{"kind":"intent","padding":"'+b'x'*(20480-len(b'{"kind":"intent","padding":""}'))+b'"}';assert len(raw)==20480
 for i in range(130):
  f=child/(f'{i:032x}.podman-v2.000.json');f.write_bytes(raw);f.chmod(0o600)
 consumed=[0];read=d._read
 def late_refusal(*a,**kw):
  b=read(*a,**kw);consumed[0]+=len(b);raise ValueError('synthetic post-read refusal')
 with mock.patch.object(d,'_read',side_effect=late_refusal):
  s=state.stat();q=private.stat();value=d.snapshot(state,private/'stats.json','3'*64,(s.st_dev,s.st_ino),(q.st_dev,q.st_ino))
 results['failed_validation_budget']={'actual_bytes_read':consumed[0],'reported_bytes_read':value.get('bytes_read'),
    'claimed_global_limit':d.BYTE_LIMIT,'global_limit_exceeded':consumed[0]>d.BYTE_LIMIT,
    'qualification_pass':value['qualification_pass'],'action_authority':value['action_authority']}
(root/'offline-controls.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results,indent=2))
