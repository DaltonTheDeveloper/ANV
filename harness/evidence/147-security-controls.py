import ast, hashlib, json
from pathlib import Path
root=Path('/workspace/ANV')
p=root/'harness/podman_work_pty.py';d=root/'harness/podman_discovery.py'
a=ast.parse(p.read_text());b=ast.parse(d.read_text())
functions=[n for n in a.body if isinstance(n,ast.FunctionDef) and n.name in ['complete_lines','assert_no_owner_result','authority_modes','work_classification']]
assert len(functions)==4
ns={};exec(compile(ast.Module(body=functions,type_ignores=[]),str(p),'exec'),ns)
run=next(n for n in a.body if isinstance(n,ast.FunctionDef) and n.name=='run_case')
assignments=[]
for target in ['code','footer']:
    found=[n for n in ast.walk(run) if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==target]
    assert len(found)==1;assignments+=found
checks=[n for n in ast.walk(run) if isinstance(n,ast.Assert) and isinstance(n.msg,ast.Constant) and n.msg.value=='one exact actual CLI verified-status footer']
assert len(checks)==1
normal=compile(ast.Module(body=assignments+checks,type_ignores=[]),str(p),'exec')
loops=[n for n in ast.walk(b) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='marker' and isinstance(n.iter,ast.List) and any(isinstance(x,ast.Constant) and x.value==b'PTY session completed;' for x in n.iter.elts)]
assert len(loops)==1
absence=compile(ast.Module(body=loops,type_ignores=[]),str(d),'exec')
rows=[]
def check(name,f,refuse=False):
    try:f()
    except AssertionError:
        assert refuse,name;rows.append({'control':name,'result':'refused'});return
    assert not refuse,name;rows.append({'control':name,'result':'accepted'})
guest=b'ANV_REVIEWED_DONE\r\n'
check('authority launcher genuine guest only',lambda:ns['assert_no_owner_result'](guest))
check('authority discovery genuine guest only',lambda:exec(absence,{'terminal_data':guest}))
markers=[b'PTY session completed;',b'PTY session ended;',b'reviewed patch exported',b'verified agent exit status',b'agent exit status']
for i,marker in enumerate(markers):
    check('authority launcher success impostor '+str(i),lambda marker=marker:ns['assert_no_owner_result'](guest+marker+b'\r\n'),True)
    check('authority discovery success impostor '+str(i),lambda marker=marker:exec(absence,{'terminal_data':guest+marker+b'\r\n'}),True)
for mode,code in [('full',0),('stream-failure',7)]:
    footer=f'PTY session completed; reviewed patch exported (verified agent exit status {code}; text-100644 convention; original modes unverified)'.encode()
    def verify(content,mode=mode):exec(normal,{'terminal':content,'mode':mode,'complete_lines':ns['complete_lines']})
    check(mode+' exact normal footer',lambda:verify(guest+footer+b'\r\n'))
    for label,content in [('missing',guest),('duplicate',guest+footer+b'\n'+footer+b'\n'),('suffix',guest+footer+b' impostor\n')]:
        check(mode+' normal '+label,lambda content=content:verify(content),True)
assert ns['authority_modes']('pty-legacy')==['full','stream-failure']
assert ns['authority_modes']('pty-signed')==['full','stream-failure']
assert ns['authority_modes']('pty-legacy-authority')==['plan-change']
assert ns['authority_modes']('pty-signed-authority')==['plan-change','signer-change']
print(json.dumps({'scope':'source-extracted offline marker/count controls only; no terminal/provider/native operation','source_sha256':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest(),str(d.relative_to(root)):hashlib.sha256(d.read_bytes()).hexdigest()},'controls':rows,'count':len(rows),'passed':True},indent=2))
