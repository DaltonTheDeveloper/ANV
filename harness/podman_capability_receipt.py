"""Source-free owner capability receipts; never full backend qualification."""
if not __debug__:
    raise RuntimeError('optimized capability receipt validation refused')

import base64
import hashlib
import re
from podman_cleanup_receipt import _record_chain

CLASSIFICATION = 'ACTUAL_NATIVE_PODMAN_SOURCE_FREE_OWNER_CAPABILITY_ONLY'
MESSAGE = b'native Linux Podman reviewed workspace capability/cleanup check passed; synthetic data only; full backend qualification incomplete\n'
TEXT = b'ANV reviewed workspace capability control\n'
FLAGS = ('success', 'source_free_before_project_setup', 'uninitialized_state_refused',
         'owner_stdin_writer_held_open', 'real_output_eof_and_process_join',
         'exact_resource_sets_restored', 'complete_done_journal', 'observer_handles_closed')

def _identity(value):
    assert type(value) is str and len(value)<128 and re.fullmatch(r'unix:(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)',value)
    assert all(int(part)<1<<64 for part in value.split(':')[1:])

def _directory(value, sandbox=False):
    assert type(value) is dict and set(value)=={'device','inode','mode','uid','gid'}
    for key in value:assert type(value[key]) is int and 0<=value[key]<(1<<(64 if key in ['device','inode'] else 32))
    assert value['inode']>0 and value['mode']&0o170000==0o040000 and value['mode']&0o7000==0
    if sandbox:assert value['uid']==value['gid']==65534 and value['mode']&0o7777==0o700
    else:assert value['uid']==0 and value['mode']&0o022==0
    return 'unix:%d:%d'%(value['device'],value['inode'])

def _same_binding(value, expected):
    assert type(value) is dict and set(value)==set(expected)
    assert all(type(value[key]) is type(expected[key]) and value[key]==expected[key] for key in expected)

def _native_associations(records,binding):
    # Narrow fixed-work record shape/association checks. The actual native Go
    # loader remains the authority for filesystem identity and provider facts.
    base={'domain','sequence','file_identity','previous_file_identity','previous_sha256','kind','intent','container_id','parent_custody'}
    for index,record in enumerate(records):
        extension={'retirement'} if index==8 else {'execution_id'} if index in [14,22] else set()
        assert set(record)==base|extension
        if index==0:
            intent=record['intent'];assert type(intent) is dict and set(intent)=={'binding','runtime_root_identity','runtime_marker_identity','lease_identity'}
            _same_binding(intent['binding'],binding)
            for key in ['runtime_root_identity','runtime_marker_identity','lease_identity']:_identity(intent[key])
        else:assert record['intent'] is None
        if index!=6:assert record['container_id']==''
        if index!=8:assert record['parent_custody'] is None
    cid=records[6]['container_id'];assert type(cid) is str and re.fullmatch('[0-9a-f]{64}',cid)
    executions=[records[index]['execution_id'] for index in [14,22]]
    assert len(set(executions))==2 and all(type(value) is str and re.fullmatch('[0-9a-f]{64}',value) and value!=cid for value in executions)
    parent=records[8]['parent_custody'];assert type(parent) is dict and set(parent)=={'root','graph','volumes','parent'}
    assert _directory(parent['root'])==binding['profile_root_identity'] and _directory(parent['graph'])==binding['graph_identity']
    _directory(parent['volumes']);_directory(parent['parent'],True)
    locator=records[8]['retirement'];assert type(locator) is dict and set(locator)=={'domain','binding','container_id','init','cgroup_root','cgroup_mount_id','cgroup_nodes'}
    assert locator['domain']=='ANV-NATIVE-RETIREMENT-LOCATOR-1' and locator['container_id']==cid
    _same_binding(locator['binding'],binding)
    init=locator['init'];assert type(init) is dict and set(init)=={'pid','birth','cgroup'}
    assert type(init['pid']) is int and 1<init['pid']<=2147483647
    assert type(init['birth']) is str and re.fullmatch('[1-9][0-9]*',init['birth']) and int(init['birth'])<1<<64
    path=init['cgroup'];assert type(path) is str and 0<len(path)<=4096 and path.startswith('/')
    parts=path[1:].split('/');assert 1<=len(parts)<=16 and all(re.fullmatch('[A-Za-z0-9_.-]+',part) and part not in ['.','..'] for part in parts)
    assert parts[-1]=='libpod-'+cid
    root=locator['cgroup_root'];_directory(root)
    assert type(locator['cgroup_mount_id']) is int and 0<locator['cgroup_mount_id']<1<<64
    nodes=locator['cgroup_nodes'];assert type(nodes) is list and len(nodes)==len(parts)
    inodes={root['inode']}
    for index,node in enumerate(nodes):
        assert type(node) is dict and set(node)=={'relative','identity'} and node['relative']=='/'.join(parts[:index+1])
        _directory(node['identity']);identity=node['identity']
        assert identity['device']==root['device'] and identity['inode'] not in inodes;inodes.add(identity['inode'])

def validate_capability(proof, image, cli_sha256):
    assert type(proof) is dict
    assert set(proof)==set(FLAGS)|{'classification','runtime_state','owner_cli_sha256','image','commands','records','binding','transaction','fixed_guest_argv','seed_file_sha256'}
    assert proof['classification']==CLASSIFICATION and all(proof[k] is True for k in FLAGS)
    assert proof['image']==image and re.fullmatch('sha256:[0-9a-f]{64}',image)
    assert proof['owner_cli_sha256']==cli_sha256 and re.fullmatch('[0-9a-f]{64}',cli_sha256)
    state=proof['runtime_state'];assert type(state) is str and state.startswith('/') and 0<len(state)<=4096 and '\x00' not in state
    commands=proof['commands'];assert type(commands) is list and len(commands)==3
    assert [c['exit_code'] for c in commands]==[1,0,0]
    for command in commands:
        assert set(command)=={'argv','exit_code','expected_exit_code','stdout','stderr','stdout_sha256','stderr_sha256'}
        assert type(command['exit_code']) is int and type(command['expected_exit_code']) is int and command['expected_exit_code']==command['exit_code']
        assert type(command['argv']) is list and all(type(a) is str and 0<len(a)<=4096 and '\x00' not in a for a in command['argv'])
    argv=commands[0]['argv'];assert argv==commands[2]['argv'] and len(argv)==7
    assert argv[0].startswith('/') and argv[1:3]==['--runtime-state',state] and argv[3]=='--podman-profile' and argv[4].startswith('/') and argv[5:]==['backend-check-changes',image]
    assert commands[1]['argv']==[argv[0],'runtime-init',state]
    outputs=[]
    for command in commands:
        data=[]
        for key in ['stdout','stderr']:
            value=command[key];assert type(value) is str and len(value)<=8192*4//3+8
            raw=base64.b64decode(value,validate=True);assert len(raw)<=8192 and hashlib.sha256(raw).hexdigest()==command[key+'_sha256'];data.append(raw)
        assert sum(map(len,data))<=8192;outputs.append(data)
    assert outputs[0][0]==b'' and outputs[0][1].startswith(b'ANV: guard refused:') and outputs[0][1].count(b'\n')==1 and outputs[0][1].endswith(b'\n')
    assert outputs[1]==[b'owner-private runtime state initialized; keep outside agent inputs\n',b'']
    assert outputs[2]==[MESSAGE,b'']
    assert proof['fixed_guest_argv']==['/bin/sleep','0'] and proof['seed_file_sha256']==hashlib.sha256(TEXT).hexdigest()
    tx=proof['transaction'];assert type(tx) is str and re.fullmatch('[0-9a-f]{32}',tx)
    raw,records=_record_chain(proof['records'])
    expected=['intent','provider-gates-begin','provider-work-begin','volume-start','volume-ack','container-start','container-ack','start-begin','start-ack-native','pause-begin','pause-ack','unpause-begin','unpause-ack']
    execution=['exec-create-begin','exec-create-ack','exec-start-begin','exec-terminal-ack']
    expected+=execution+['pause-begin','pause-ack','unpause-begin','unpause-ack']+execution+['pause-begin','pause-ack','work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
    assert [r['kind'] for r in records]==expected and len(records)==35
    binding=proof['binding'];assert binding==records[0]['intent']['binding']
    assert set(binding)=={'domain','version','backend','policy','service_sha256','boot_epoch_sha256','profile_root_identity','graph_identity','image','transaction'}
    assert binding['domain']=='ANV-PODMAN-WORKSPACE-JOURNAL-2' and type(binding['version']) is int and binding['version']==2
    assert binding['backend']=='podman' and binding['policy']=='native-rootful-linux-offline-1' and binding['image']==image and binding['transaction']==tx
    for key in ['service_sha256','boot_epoch_sha256']:assert re.fullmatch('[0-9a-f]{64}',binding[key])
    for key in ['profile_root_identity','graph_identity']:_identity(binding[key])
    _native_associations(records,binding)
    return proof
