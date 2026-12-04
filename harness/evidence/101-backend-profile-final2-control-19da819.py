import ast, errno, hashlib, json, os, stat, tempfile
from pathlib import Path
from types import SimpleNamespace

raw=Path('/workspace/scratch/anv-backend-profile-final2-19da819.py.txt').read_text()
tree=ast.parse(raw)
main=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='main')
block=next(x for x in main.body if isinstance(x,ast.Try) and x.finalbody)
code=compile(ast.fix_missing_locations(ast.Module(body=block.finalbody[:3],type_ignores=[])),'extracted-fixed-profile-finally','exec')
cap=4*1024*1024
results={}
with tempfile.TemporaryDirectory(prefix='anv-reviewer-profile-',dir='/workspace/scratch') as temporary:
    for case in ['valid','exact-cap','over-cap','empty','missing','symlink','directory','fifo','read-error','stat-error','wrap-error']:
        output=Path(temporary)/case;output.mkdir()
        path=output/'forward-cpu.pprof'
        data=b'synthetic CPU-profile collector control'
        if case in ['valid','read-error','stat-error','wrap-error']:path.write_bytes(data)
        elif case=='exact-cap':data=b'x'*cap;path.write_bytes(data)
        elif case=='over-cap':path.write_bytes(b'x'*(cap+1))
        elif case=='empty':path.touch()
        elif case=='symlink':
            target=output/'own-target';target.write_bytes(data);path.symlink_to(target)
        elif case=='directory':path.mkdir()
        elif case=='fifo':os.mkfifo(path,0o600)
        fds=[];reads=[]
        def opened(*args):
            fd=os.open(*args);fds.append(fd);return fd
        class Stream:
            def __init__(self,fd,mode,closefd=True):
                if case=='wrap-error':raise ValueError('synthetic fdopen failure')
                self.stream=os.fdopen(fd,mode,closefd=closefd)
            def __enter__(self):self.stream.__enter__();return self
            def __exit__(self,*args):return self.stream.__exit__(*args)
            def fileno(self):return self.stream.fileno()
            def read(self,size):
                reads.append(size)
                assert size==cap+1
                if case=='read-error':raise OSError('synthetic read failure')
                return self.stream.read(size)
        def fstat(fd):
            if case=='stat-error':raise OSError('synthetic stat failure')
            return os.fstat(fd)
        proxy=SimpleNamespace(open=opened,fdopen=Stream,fstat=fstat,close=os.close,O_RDONLY=os.O_RDONLY,O_NOFOLLOW=os.O_NOFOLLOW,O_NONBLOCK=os.O_NONBLOCK)
        report={'forward_cpu_profile':{'available':False,'qualification_authority':False,'deadline_change':False}}
        ns={'output':output,'report':report,'forward_pending':True,'lifecycle_pending':True,'cleanup_ok':True,'hashlib':hashlib,'os':proxy,'stat':stat}
        exec(code,ns)
        profile=report['forward_cpu_profile']
        assert ns['cleanup_ok'] is False and len(report['cleanup_errors'])==2
        assert profile['qualification_authority'] is False and profile['deadline_change'] is False
        good=case in ['valid','exact-cap']
        assert profile['available'] is good
        if good:
            assert profile['size_bytes']==len(data) and profile['sha256']==hashlib.sha256(data).hexdigest()
        else:assert profile['diagnostic_error_type'] in ['OSError','ValueError','FileNotFoundError','IsADirectoryError']
        leaks=[]
        for fd in fds:
            try:os.fstat(fd)
            except OSError as error:assert error.errno==errno.EBADF
            else:leaks.append(fd);os.close(fd)
        results[case]={'available':profile['available'],'retention_reached':True,'diagnostic_error_type':profile.get('diagnostic_error_type'),'bounded_read_sizes':reads,'fd_leaks':len(leaks)}
print(json.dumps(results,indent=2))
assert not any(x['fd_leaks'] for x in results.values())
