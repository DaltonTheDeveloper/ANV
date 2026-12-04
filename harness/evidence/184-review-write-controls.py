from pathlib import Path
import errno,importlib.util,os,tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('copy_under_review',Path(__file__).parent/'harness/homebrew_fixture.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory(prefix='own-merge-write-') as raw:
 root=Path(raw);src=root/'source';src.mkdir();(src/'missing').write_bytes(b'public-fixed-cache-content')
 dst=root/'short';dst.mkdir();write=os.write
 def short(fd,data):return write(fd,data[:3])
 with patch.object(m.os,'write',side_effect=short):m.copy_cache(src,dst,merge_existing=True)
 assert (dst/'missing').read_bytes()==(src/'missing').read_bytes()
 print('PASS repeated partial writes produce exact bytes')
 dst=root/'error';dst.mkdir();closed=[];close=os.close
 def fail(fd,data):raise OSError(errno.EIO,'synthetic owned-copy write failure')
 def observed_close(fd):closed.append(fd);close(fd)
 with patch.object(m.os,'write',side_effect=fail),patch.object(m.os,'close',side_effect=observed_close):
  try:m.copy_cache(src,dst,merge_existing=True)
  except OSError as e:assert e.errno==errno.EIO
  else:raise AssertionError('write failure accepted')
 assert closed
 for fd in closed:
  try:os.fstat(fd)
  except OSError as e:assert e.errno==errno.EBADF
  else:raise AssertionError('owned descriptor leaked')
 assert (dst/'missing').exists()
 try:m.copy_cache(src,dst,merge_existing=True)
 except AssertionError:pass
 else:raise AssertionError('partial existing entry overwritten')
 print('PASS write failure closes descriptor and retained partial refuses retry')
