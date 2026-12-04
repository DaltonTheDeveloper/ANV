from pathlib import Path
import os,subprocess,tempfile

def call(args,env):
 return subprocess.run(['/usr/bin/git',*args],env=env,stdin=subprocess.DEVNULL,close_fds=True,capture_output=True,timeout=15)
with tempfile.TemporaryDirectory(prefix='own-git-safe-control-') as raw:
 root=Path(raw);repo=root/'cache';repo.mkdir();home=root/'home';home.mkdir()
 env={'PATH':'/usr/bin:/bin','HOME':str(home),'LC_ALL':'C','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1','GIT_TERMINAL_PROMPT':'0'}
 assert call(['init','--quiet',str(repo)],env).returncode==0
 (repo/'public').write_bytes(b'public-source-only')
 assert call(['-C',str(repo),'add','public'],env).returncode==0
 assert call(['-c','user.name=Synthetic','-c','user.email=synthetic@example.invalid','-C',str(repo),'commit','--quiet','-m','synthetic'],env).returncode==0
 forced=dict(env,GIT_TEST_ASSUME_DIFFERENT_OWNER='1')
 fixed=['-c','safe.directory='+str(repo),'-c','core.hooksPath=/dev/null','-c','protocol.file.allow=always','clone','--no-local','--no-hardlinks','--quiet']
 failed=call([*fixed,repo.as_uri(),str(root/'command-only')],forced)
 assert failed.returncode==128 and b'dubious ownership' in failed.stderr
 print('PASS command-only exception refuses upload-pack (128)')
 config=root/'git-clone.config';config.write_text('[safe]\n\tdirectory = '+str(repo)+'\n\tdirectory = '+str(repo/'.git')+'\n');config.chmod(0o600)
 scoped=dict(forced,GIT_CONFIG_GLOBAL=str(config))
 copied=root/'copied';ok=call([*fixed,repo.as_uri(),str(copied)],scoped)
 assert ok.returncode==0,ok.stderr
 assert (copied/'public').read_bytes()==b'public-source-only'
 assert not (copied/'.git/objects/info/alternates').exists()
 def ids(path):return {(p.stat().st_dev,p.stat().st_ino) for p in path.rglob('*') if p.is_file()}
 assert not ids(repo/'.git/objects') & ids(copied/'.git/objects')
 print('PASS dedicated exact config clones independent objects (0)')
 other=root/'unlisted';other.mkdir();assert call(['init','--quiet',str(other)],env).returncode==0
 denied=call(['-c','protocol.file.allow=always','clone','--no-local','--no-hardlinks','--quiet',other.as_uri(),str(root/'unlisted-copy')],scoped)
 assert denied.returncode==128 and b'dubious ownership' in denied.stderr
 assert forced['GIT_CONFIG_GLOBAL']=='/dev/null'
 print('PASS unlisted repository still refuses; base environment unchanged')
