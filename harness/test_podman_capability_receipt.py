import base64
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

import podman_capability_receipt as v


def fixture():
    image='sha256:'+'a'*64;cli='b'*64;tx='c'*32
    binding={'domain':'ANV-PODMAN-WORKSPACE-JOURNAL-2','version':2,'backend':'podman','policy':'native-rootful-linux-offline-1','service_sha256':'d'*64,'boot_epoch_sha256':'e'*64,'profile_root_identity':'unix:1:2','graph_identity':'unix:1:3','image':image,'transaction':tx}
    kinds=['intent','provider-gates-begin','provider-work-begin','volume-start','volume-ack','container-start','container-ack','start-begin','start-ack-native','pause-begin','pause-ack','unpause-begin','unpause-ack']
    execute=['exec-create-begin','exec-create-ack','exec-start-begin','exec-terminal-ack']
    kinds+=execute+['pause-begin','pause-ack','unpause-begin','unpause-ack']+execute+['pause-begin','pause-ack','work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
    cid='f'*64
    directory=lambda inode,device=1,uid=0,gid=0,mode=0o40700:{'device':device,'inode':inode,'mode':mode,'uid':uid,'gid':gid}
    parent={'root':directory(2),'graph':directory(3),'volumes':directory(4),'parent':directory(5,uid=65534,gid=65534)}
    locator={'domain':'ANV-NATIVE-RETIREMENT-LOCATOR-1','binding':binding,'container_id':cid,'init':{'pid':42,'birth':'7','cgroup':'/libpod_parent/libpod-'+cid},'cgroup_root':directory(1,device=2,mode=0o40755),'cgroup_mount_id':9,'cgroup_nodes':[{'relative':'libpod_parent','identity':directory(2,device=2)},{'relative':'libpod_parent/libpod-'+cid,'identity':directory(3,device=2)}]}
    records=[];previous='';previous_sha=''
    for sequence,kind in enumerate(kinds):
        record={'domain':'ANV-PODMAN-WORKSPACE-JOURNAL-2','sequence':sequence,'file_identity':'unix:1:'+str(100+sequence),'previous_file_identity':previous,'previous_sha256':previous_sha,'kind':kind,'intent':None,'container_id':'','parent_custody':None}
        if sequence==0:record['intent']={'binding':binding,'runtime_root_identity':'unix:1:10','runtime_marker_identity':'unix:1:11','lease_identity':'unix:1:12'}
        if sequence==6:record['container_id']=cid
        if sequence==8:record['parent_custody']=parent;record['retirement']=locator
        if sequence in [14,22]:record['execution_id']=('1' if sequence==14 else '2')*64
        raw=json.dumps(record,separators=(',',':')).encode();records.append(base64.b64encode(raw).decode());previous=record['file_identity'];previous_sha=hashlib.sha256(raw).hexdigest()
    def command(args,code,out=b'',err=b''):
        return {'argv':args,'exit_code':code,'expected_exit_code':code,'stdout':base64.b64encode(out).decode(),'stderr':base64.b64encode(err).decode(),'stdout_sha256':hashlib.sha256(out).hexdigest(),'stderr_sha256':hashlib.sha256(err).hexdigest()}
    argv=['/owner/anv','--runtime-state','/owner/state','--podman-profile','/owner/profile','backend-check-changes',image]
    proof={k:True for k in v.FLAGS}
    proof.update({'classification':v.CLASSIFICATION,'runtime_state':'/owner/state','owner_cli_sha256':cli,'image':image,'commands':[command(argv,1,err=b'ANV: guard refused: synthetic uninitialized state\n'),command(['/owner/anv','runtime-init','/owner/state'],0,b'owner-private runtime state initialized; keep outside agent inputs\n'),command(argv,0,v.MESSAGE)],'records':records,'binding':binding,'transaction':tx,'fixed_guest_argv':['/bin/sleep','0'],'seed_file_sha256':hashlib.sha256(v.TEXT).hexdigest()})
    return proof,image,cli


class CapabilityReceipts(unittest.TestCase):
    def test_repaired_foreign_or_extended_native_records_refused(self):
        proof,image,cli=fixture()
        for mode in ['retirement-binding','retirement-cid','exec-reuse','missing-native','parent-binding','agent-auth','native-auth','intent-auth','intent-float-version','retirement-float-version','intent-bool-version','retirement-bool-version']:
            with self.subTest(mode=mode):
                p=copy.deepcopy(proof);records=[json.loads(base64.b64decode(value)) for value in p['records']]
                if mode=='retirement-binding':records[8]['retirement']['binding']['image']='sha256:'+'3'*64
                elif mode=='retirement-cid':records[8]['retirement']['container_id']='3'*64
                elif mode=='exec-reuse':records[22]['execution_id']=records[14]['execution_id']
                elif mode=='missing-native':del records[8]['retirement']
                elif mode=='parent-binding':records[8]['parent_custody']['root']['inode']=999
                elif mode=='native-auth':records[8]['retirement']['init']['agent_auth']='forbidden'
                elif mode=='intent-auth':records[0]['intent']['agent_auth']='forbidden'
                elif mode=='intent-float-version':records[0]['intent']['binding']['version']=2.0
                elif mode=='retirement-float-version':records[8]['retirement']['binding']['version']=2.0
                elif mode=='intent-bool-version':records[0]['intent']['binding']['version']=True
                elif mode=='retirement-bool-version':records[8]['retirement']['binding']['version']=True
                else:records[1]['agent_auth']='forbidden'
                previous='';previous_sha='';encoded=[]
                for record in records:
                    record['previous_file_identity']=previous;record['previous_sha256']=previous_sha
                    raw=json.dumps(record,separators=(',',':')).encode();encoded.append(base64.b64encode(raw).decode());previous=record['file_identity'];previous_sha=hashlib.sha256(raw).hexdigest()
                p['records']=encoded
                with self.assertRaises((AssertionError,KeyError)):v.validate_capability(p,image,cli)

    def test_positive_and_required_flags(self):
        proof,image,cli=fixture();self.assertIs(v.validate_capability(proof,image,cli),proof)
        for key in v.FLAGS:
            for value in [False,1,None]:
                with self.subTest(key=key,value=value):
                    changed=copy.deepcopy(proof);changed[key]=value
                    with self.assertRaises(AssertionError):v.validate_capability(changed,image,cli)
        for key in ['records','commands','classification','uninitialized_state_refused']:
            changed=copy.deepcopy(proof);del changed[key]
            with self.assertRaises((AssertionError,KeyError)):v.validate_capability(changed,image,cli)

    def test_changed_context_channels_and_chain_refused(self):
        proof,image,cli=fixture()
        for mode in ['image','cli','transaction','binding','argv','status','output','output-hash','chain','missing-done','guest-argv','seed','extra-auth-field']:
            with self.subTest(mode=mode):
                p=copy.deepcopy(proof)
                if mode=='image':p['image']='sha256:'+'f'*64
                elif mode=='cli':p['owner_cli_sha256']='f'*64
                elif mode=='transaction':p['transaction']='f'*32
                elif mode=='binding':p['binding']['policy']='desktop-assertion'
                elif mode=='argv':p['commands'][2]['argv'][-1]='mutable:tag'
                elif mode=='status':p['commands'][0]['exit_code']=0
                elif mode=='output':p['commands'][2]['stdout']=base64.b64encode(b'forged success\n').decode()
                elif mode=='output-hash':p['commands'][2]['stdout_sha256']='f'*64
                elif mode=='chain':p['records'][1]=p['records'][2]
                elif mode=='missing-done':p['records'].pop()
                elif mode=='guest-argv':p['fixed_guest_argv']=['/bin/sh','-c','agent']
                elif mode=='seed':p['seed_file_sha256']='f'*64
                else:p['agent_auth']='not permitted'
                with self.assertRaises((AssertionError,KeyError)):v.validate_capability(p,image,cli)

    def test_optimized_verifier_refused(self):
        result=subprocess.run([sys.executable,'-O','-c','import podman_capability_receipt'],cwd=Path(v.__file__).parent,capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
