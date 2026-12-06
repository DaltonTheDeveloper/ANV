from pathlib import Path
import importlib.util, os, tempfile
SOURCE = Path(__file__).parent/'initial/harness/homebrew_fixture.py'
spec=importlib.util.spec_from_file_location('fixture_under_review',SOURCE)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory(prefix='own-cache-control-') as raw:
 root=Path(raw)
 src=root/'positive';src.mkdir();(src/'file').write_bytes(b'public-cache-fixture');(src/'link').symlink_to('file')
 before=m.inventory(src);digest=m.copy_cache(src,root/'copied')
 assert m.inventory(src)==m.inventory(root/'copied')==before
 assert (src/'file').stat().st_ino != (root/'copied/file').stat().st_ino
 assert (root/'copied/link').is_symlink() and len(digest)==64
 print('PASS exact copy/internal link/no shared inode')
 cases=[]
 outside=root/'outside';outside.write_bytes(b'public-outside')
 a=root/'escape';a.mkdir();(a/'link').symlink_to('../outside');cases.append(('external symlink',lambda:m.inventory(a)))
 b=root/'hardlinks';b.mkdir();(b/'first').write_bytes(b'public');os.link(b/'first',b/'second');cases.append(('hardlink',lambda:m.inventory(b)))
 c=root/'fifo';c.mkdir();os.mkfifo(c/'pipe');cases.append(('FIFO',lambda:m.inventory(c)))
 d=root/'setid';d.mkdir();(d/'file').write_bytes(b'public');(d/'file').chmod(0o4755);cases.append(('set-ID',lambda:m.inventory(d)))
 cases.append(('existing destination',lambda:m.copy_cache(src,root/'copied')))
 for name,call in cases:
  try:call()
  except AssertionError:print('PASS refusal '+name)
  else:raise AssertionError('accepted '+name)
