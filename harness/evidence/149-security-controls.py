import ast, copy, hashlib, json, re
from pathlib import Path
path=Path('/workspace/ANV/harness/podman_work_pty.py')
module=ast.parse(path.read_text())
function=copy.deepcopy(next(n for n in module.body if isinstance(n,ast.FunctionDef) and n.name=='complete_retained_journal'))
body=[]
for node in function.body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='directory' for t in node.targets):break
    body.append(node)
assert len(body)>5 and any(isinstance(n,ast.Assert) for n in body)
function.body=body+[ast.Return(ast.Constant(True))]
program=compile(ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[])),str(path),'exec')
tx='a'*32;name=tx+'.podman-v2.000.json';row={'transaction':tx,'records':['synthetic-raw']}
positive={'observed_record_names':[name],'records':[{'raw_base64':'synthetic-raw'}],'poison_present':False}
controls=[]
def run(label,observed,refuse=False):
    ns={'re':re,'journal_observation':lambda root:observed};exec(program,ns)
    try:ns['complete_retained_journal']('synthetic-no-open',row)
    except AssertionError:
        assert refuse,label;controls.append({'control':label,'result':'refused'});return
    assert not refuse,label;controls.append({'control':label,'result':'accepted'})
run('exact complete decoded prefix',copy.deepcopy(positive))
a=copy.deepcopy(positive);a['observed_record_names'].append(tx+'.podman-v2.001.json')
assert [r['raw_base64'] for r in a['records']]==row['records'] and not a['poison_present']
run('malformed extra tail omitted by partial decoder (old comparison accepts)',a,True)
a=copy.deepcopy(positive);a['records']=[];run('listed record incompletely decoded',a,True)
a=copy.deepcopy(positive);a['observed_record_names']=[tx+'.podman-v2.001.json'];run('gap/replaced record namespace',a,True)
a=copy.deepcopy(positive);a['records'][0]['raw_base64']='changed';run('decoded bytes changed',a,True)
a=copy.deepcopy(positive);a['poison_present']=True;run('visible poison',a,True)
prefix_result = {'scope': 'AST-extracted strict-prefix prechecks only; no filesystem/terminal/process/provider execution', 'source_sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'count': len(controls), 'controls': controls, 'passed': True}
# Full actual helper with explicitly synthetic owner metadata. No runtime-root IO.
import stat
from types import SimpleNamespace as NS
full_function=copy.deepcopy(next(n for n in module.body if isinstance(n,ast.FunctionDef) and n.name=='complete_retained_journal'))
full_program=compile(ast.Module(body=[full_function],type_ignores=[]),str(path),'exec')
marker='.anv-runtime-state';lease=tx+'.lease'
def stamp(mode,inode,uid=0,links=1):
    return NS(st_mode=mode,st_ino=inode,st_dev=1,st_uid=uid,st_nlink=links)
class SyntheticOS:
    O_RDONLY=0;O_DIRECTORY=1;O_NOFOLLOW=2;O_CLOEXEC=4;O_NONBLOCK=8
    def __init__(self):
        self.items={10:stamp(stat.S_IFDIR|0o700,10),11:stamp(stat.S_IFREG|0o600,11),12:stamp(stat.S_IFREG|0o600,12)}
        self.named=copy.deepcopy(self.items[10]);self.names=[name,marker,lease];self.opened=[];self.closed=[]
    def open(self,target,flags,dir_fd=None):
        if dir_fd is None:
            assert target=='synthetic-root';fd=10
        else:
            assert dir_fd==10;fd={marker:11,lease:12}[target]
        self.opened.append(fd);return fd
    def fstat(self,fd):return self.items[fd]
    def listdir(self,fd):assert fd==10;return self.names[:]
    def stat(self,target,follow_symlinks):assert target=='synthetic-root' and follow_symlinks is False;return self.named
    def close(self,fd):self.closed.append(fd)
meta=[]
for case in ['valid','extra-namespace','marker-identity','lease-identity','root-identity','named-root-replaced','lease-permissions','marker-link','marker-type','missing-lease-name','root-owner']:
    fake=SyntheticOS();r=copy.deepcopy(row);r['intent']={'runtime_root_identity':'unix:1:10','runtime_marker_identity':'unix:1:11','lease_identity':'unix:1:12'}
    if case=='extra-namespace':fake.names.append('unexpected')
    if case=='marker-identity':r['intent']['runtime_marker_identity']='unix:1:999'
    if case=='lease-identity':r['intent']['lease_identity']='unix:1:999'
    if case=='root-identity':r['intent']['runtime_root_identity']='unix:1:999'
    if case=='named-root-replaced':fake.named.st_ino=99
    if case=='lease-permissions':fake.items[12].st_mode=stat.S_IFREG|0o644
    if case=='marker-link':fake.items[11].st_nlink=2
    if case=='marker-type':fake.items[11].st_mode=stat.S_IFIFO|0o600
    if case=='missing-lease-name':fake.names.remove(lease)
    if case=='root-owner':fake.items[10].st_uid=1000
    ns={'re':re,'os':fake,'stat':stat,'journal_observation':lambda root:copy.deepcopy(positive)}
    exec(full_program,ns)
    try:
        got=ns['complete_retained_journal']('synthetic-root',r)
    except AssertionError:
        assert case!='valid',case;meta.append({'control':'synthetic owner metadata '+case,'result':'refused'})
    else:
        assert case=='valid' and got['complete_exact_namespace_after_checker_exit'] is True,case
        meta.append({'control':'synthetic owner metadata '+case,'result':'accepted'})
    assert sorted(fake.opened)==sorted(fake.closed),(case,fake.opened,fake.closed)
all_controls=prefix_result['controls']+meta
print(json.dumps({'scope':'Actual helper AST; strict-prefix pure data plus explicitly synthetic owner metadata. No runtime-root filesystem, child signal, terminal, provider or native attestation.','source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'count':len(all_controls),'controls':all_controls,'passed':True},indent=2))
