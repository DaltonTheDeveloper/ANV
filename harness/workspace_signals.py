"""Actual CLI workspace cancellation; synthetic source and image only."""
import os, selectors, signal, subprocess, sys, time
binary,snapshot,digest,image,patch,config=sys.argv[1:]
cmd=['/usr/local/bin/docker' if os.path.exists('/usr/local/bin/docker') else '/usr/bin/docker','--config',config,'--host=unix:///var/run/docker.sock']
def containers():
 p=subprocess.run(cmd+['ps','--all','--quiet','--filter=label=org.anv.run','--filter=ancestor='+image],env={'PATH':'/usr/local/bin:/usr/bin:/bin'},capture_output=True,text=True,timeout=10,check=True)
 return p.stdout.strip()
assert not containers()
p=subprocess.Popen([binary,'work',snapshot,digest,image,patch,'/probe','hang'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
try:
 selector=selectors.DefaultSelector();selector.register(p.stdout,selectors.EVENT_READ)
 deadline=time.monotonic()+20;observed=False
 while time.monotonic()<deadline:
  if selector.select(.1):
   line=p.stdout.readline()
   if b'started' in line:observed=True;break
   if not line:break
  if p.poll() is not None:break
 selector.close()
 assert observed,'workspace never reached running positive control'
 p.send_signal(signal.SIGTERM)
 out,err=p.communicate(timeout=20)
 assert p.returncode!=0 and not os.path.exists(patch)
 assert not containers(),'cancelled workspace container remains'
 print('workspace-cli-signal-cleanup-no-patch=true')
finally:
 if p.poll() is None:
  p.send_signal(signal.SIGTERM)
  try:p.wait(timeout=15)
  except subprocess.TimeoutExpired:p.kill();p.wait()
