import ast, hashlib, json
from pathlib import Path
from types import SimpleNamespace

raw=Path('/workspace/scratch/anv-backend-profile-initial-19da819.py.txt').read_text()
tree=ast.parse(raw)
main=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='main')
block=next(x for x in main.body if isinstance(x,ast.Try) and x.finalbody)
assert isinstance(block.finalbody[0],ast.If)
code=compile(ast.fix_missing_locations(ast.Module(body=block.finalbody[:2],type_ignores=[])),'extracted-profile-finally','exec')
cap=4*1024*1024
class FakePath:
    def __init__(self,mode):self.mode=mode;self.bytes_read=0
    def __truediv__(self,name):return self
    def is_file(self):return True
    def stat(self):return SimpleNamespace(st_size=1)
    def read_bytes(self):
        if self.mode=='error':raise OSError('synthetic diagnostic failure')
        data=b'x'*(cap+1);self.bytes_read=len(data);return data
results={}
for mode in ['error','growth']:
    output=FakePath(mode)
    ns={'output':output,'report':{'forward_cpu_profile':{'available':False}},'forward_pending':True,'cleanup_ok':True,'hashlib':hashlib}
    try:exec(code,ns)
    except OSError:results[mode]={'exception':True,'retention_reached':ns['cleanup_ok'] is False}
    else:results[mode]={'exception':False,'retention_reached':ns['cleanup_ok'] is False,'bytes_read':output.bytes_read,'reported_size':ns['report']['forward_cpu_profile']['size_bytes'],'available':ns['report']['forward_cpu_profile']['available']}
assert results['error']=={'exception':True,'retention_reached':False}
assert results['growth']['bytes_read']==cap+1 and results['growth']['reported_size']==1 and results['growth']['available'] is True
print(json.dumps(results,indent=2))
