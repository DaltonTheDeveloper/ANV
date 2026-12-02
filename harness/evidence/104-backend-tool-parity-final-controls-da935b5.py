import ast, copy, json, re, subprocess
from pathlib import Path
from types import SimpleNamespace

raw=Path('/workspace/scratch/anv-backend-tool-parity-final-harness-da935b5.py.txt').read_text()
tree=ast.parse(raw);nodes=None
for parent in ast.walk(tree):
    for _,value in ast.iter_fields(parent):
        if isinstance(value,list):
            for index,node in enumerate(value):
                if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='tool_test' for t in node.targets):
                    end=next(i for i in range(index,len(value)) if isinstance(value[i],ast.Assign) and any(isinstance(t,ast.Subscript) and isinstance(t.value,ast.Name) and t.value.id=='caps' and isinstance(t.slice,ast.Constant) and t.slice.value=='managed_fresh_stream_full_tool_parity_only' for t in value[i].targets))
                    nodes=value[index:end+1]
assert nodes
code=compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),'tool-parity-driver-extract','exec')
roles=['podman','conmon','runtime','seccomp'];identity='f'*64
provision={role:{'Path':'/synthetic/'+role,'SHA256':str(i+1)*64,'Identity':'unix:1:'+str(i+2)} for i,role in enumerate(roles)}
row={'classification':'NATIVE_FRESH_TOOL_HASH_PARITY_ONLY','service_identity_sha256':identity,'tools':{role:{'fingerprint':copy.deepcopy(provision[role]),'raw_bytes':1,'two_fresh_streams_match':True,'wrong_expected_hash_refused':True} for role in roles},'seccomp_original_copy_matches':True,'resource_requests_submitted':0,'workspace_admission':False,'provider_order_qualified':False,'full_product_completion':False}
def emitted(value):return ('=== RUN   TestPodmanToolFingerprintParity\nANV_TOOL_FINGERPRINT_PARITY='+json.dumps(value)+'\n--- PASS: TestPodmanToolFingerprintParity (0.01s)\nPASS\n').encode()

def run(name,change=None,mode=None):
    value=copy.deepcopy(row)
    if change:change(value)
    stdout=emitted(value)
    if mode=='skip':stdout=b'=== RUN   TestPodmanToolFingerprintParity\n--- SKIP: TestPodmanToolFingerprintParity (0.00s)\nPASS\n'
    elif mode=='missing':stdout=b'PASS\n'
    elif mode=='duplicate':stdout+=emitted(value)
    elif mode=='bad-json':stdout=b'ANV_TOOL_FINGERPRINT_PARITY={invalid}\n'
    elif mode=='missing-pass':stdout=stdout.replace(b'--- PASS: TestPodmanToolFingerprintParity (0.01s)\n',b'')
    elif mode=='duplicate-pass':stdout+=b'--- PASS: TestPodmanToolFingerprintParity (0.02s)\n'
    elif mode=='marker-with-skip':stdout=stdout.replace(b'--- PASS:',b'--- SKIP:')
    elif mode=='wrong-pass':stdout=stdout.replace(b'--- PASS: TestPodmanToolFingerprintParity',b'--- PASS: UnrelatedTest')
    elif mode=='unanchored-pass':stdout=stdout.replace(b'--- PASS:',b'prefix --- PASS:')
    elif mode=='bad-duration':stdout=stdout.replace(b'(0.01s)',b'(0..01s)')
    calls=[]
    def call(argv,**kwargs):
        calls.append((argv,kwargs))
        if mode=='timeout':raise subprocess.TimeoutExpired(argv,60)
        if mode=='nonzero':raise RuntimeError('synthetic checked nonzero exit')
        return SimpleNamespace(stdout=stdout)
    caps={};report={'managed_provision':{'tools':copy.deepcopy(provision)}}
    ns={'call':call,'json':json,'re':re,'PATH':'/synthetic-path','profile':Path('/synthetic-not-read'),'profile_test':'/synthetic-not-run','observations':[{'identity_sha256':identity}],'report':report,'caps':caps}
    error=None
    try:exec(code,ns)
    except Exception as e:error=type(e).__name__
    assert len(calls)==1 and calls[0][1]=={}
    assert '-test.run=^TestPodmanToolFingerprintParity$' in calls[0][0] and '-test.count=1' in calls[0][0]
    accepted=caps.get('managed_fresh_stream_full_tool_parity_only') is True
    return {'case':name,'accepted':accepted,'error_type':error}

cases=[('valid',None,None),('sparse',lambda r:r['tools'].clear(),None),('missing-role',lambda r:r['tools'].pop('seccomp'),None),('wrong-role',lambda r:r['tools'].__setitem__('fake',r['tools'].pop('runtime')),None),('wrong-hash',lambda r:r['tools']['conmon']['fingerprint'].__setitem__('SHA256','0'*64),None),('wrong-file-id',lambda r:r['tools']['runtime']['fingerprint'].__setitem__('Identity','unix:1:999'),None),('wrong-service',lambda r:r.__setitem__('service_identity_sha256','0'*64),None),('extra-schema',lambda r:r.__setitem__('unexpected',True),None),('wrong-class',lambda r:r.__setitem__('classification','PASS'),None),('missing-row-field',lambda r:r['tools']['podman'].pop('fingerprint'),None),('raw-bool',lambda r:r['tools']['podman'].__setitem__('raw_bytes',True),None),('raw-zero',lambda r:r['tools']['seccomp'].__setitem__('raw_bytes',0),None),('raw-over-cap',lambda r:r['tools']['seccomp'].__setitem__('raw_bytes',2*1024*1024+1),None),('stream-false',lambda r:r['tools']['runtime'].__setitem__('two_fresh_streams_match',False),None),('refusal-false',lambda r:r['tools']['runtime'].__setitem__('wrong_expected_hash_refused',False),None),('copy-false',lambda r:r.__setitem__('seccomp_original_copy_matches',False),None),('resource-positive',lambda r:r.__setitem__('resource_requests_submitted',1),None),('scope-true',lambda r:r.__setitem__('workspace_admission',True),None),('skip',None,'skip'),('missing',None,'missing'),('duplicate',None,'duplicate'),('bad-json',None,'bad-json'),('timeout',None,'timeout'),('nonzero',None,'nonzero')]+[(mode,None,mode) for mode in ['missing-pass','duplicate-pass','marker-with-skip','wrong-pass','unanchored-pass','bad-duration']]
results=[run(*case) for case in cases]
assert results[0]['accepted'] and all(not r['accepted'] for r in results[1:])
coercions=[run('resource-bool',lambda r:r.__setitem__('resource_requests_submitted',False)),run('resource-float',lambda r:r.__setitem__('resource_requests_submitted',0.0))]
assert all(not r['accepted'] for r in coercions)
print(json.dumps({'strict_cases':results,'numeric_type_controls':coercions},indent=2))
