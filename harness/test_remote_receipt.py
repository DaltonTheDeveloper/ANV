"""Adversarial report-integrity controls; not native/SSH/backend evidence."""
import copy
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import remote_receipt as receipt


def fixture():
    source='a'*40; binary='b'*64
    r={'classification':receipt.CLASSIFICATION,'qualification_pass':True,'pending':False,'finite_evidence_publication_verified':True,
       'full_product_completion':False,'vm_qualified':False,'online_agent_qualified':False,'rejected_terminal_status_qualified':False,
       'source_commit':source,'source_tree':'c'*40,'binary_sha256':binary,'producer_claims':{'fixture_sha256':'d'*64,'native_prelude_sha256':'e'*64},'retained_fixture':'/synthetic','driver_sha256':hashlib.sha256(b'producer').hexdigest(),
       'backend':'docker','image':'sha256:'+'f'*64,'arch':'amd64','uid':0,
       'same_client_worker_binary':True,'owner_stdin_unchanged':True,'real_process_and_protocol_join':True,'fixture_config_removed_after_join':True,
       'ssh_peer':{'classification':'SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY','binary_sha256':binary,'connections':4,'authenticated':4,
                   'exec_accepted':4,'completed':4,'active':0,'rejected_requests':0,'worker_exits':[1,0,0,0],'outcomes':[{'started':True,'normal_exit':True,'exit_code':code,'context_cancelled':False,'forced_join':False,'io_complete':True} for code in [1,0,0,0]],'full_product_completion':False},
       'cases':[{'case':'wrong-binding','owner_exit':1,'no_state_allocated':True,'resources_restored':True},
                {'case':'source-free-check','owner_exit':0,'transaction_count':1,'nonce':'1'*32,'resources_restored':True},
                {'case':'bad-local-plan','owner_exit':1,'no_state_allocated':True,'resources_restored':True}], 'journals':[]}
    for name,code,nonce in [('full',0,'2'*32),('exit7',7,'3'*32)]:
        r['cases'].append({'case':name,'owner_exit':0 if code==0 else 1,'verified_guest_exit':code,'manual_patch_replayed':True,'originals_unchanged':True,
                           'resources_restored':True,'transaction_count':2,'nonce':nonce,'patch_sha256':'1'*64,'patch_path':'remote-'+name+'.patch',
                           'stdout_sha256':'2'*64,'stderr_sha256':'3'*64})
    n=1
    for nonce,count in [('1'*32,1),('2'*32,2),('3'*32,2)]:
        rows=[]
        for _ in range(count):rows.append({'transaction':format(n,'032x'),'intent_base64':base64.b64encode(json.dumps({'version':1,'backend':'docker','endpoint':'unix:///var/run/docker.sock','engine_sha256':'5'*64,'image':r['image'],'transaction':format(n,'032x'),'root_identity':'unix:1:2','lease_identity':'unix:1:'+str(n+2)},separators=(',',':')).encode()).decode(),'done_value':'observed-absent-v1','done':True});n+=1
        r['journals'].append({'nonce':nonce,'transactions':rows})
    return r,source,binary


class RemoteReceipt(unittest.TestCase):
    def rejected(self,r):
        with self.assertRaises((ValueError,KeyError,TypeError,AssertionError)):
            receipt.validate_report(r,'a'*40,'b'*64,'docker')

    def test_closed_scope_source_binary_and_complete_peer(self):
        r,s,b=fixture();self.assertIs(receipt.validate_report(r,s,b,'docker'),r)
        mutations=[('qualification_pass',False),('qualification_pass',1),('pending',True),('full_product_completion',True),
                   ('vm_qualified',True),('online_agent_qualified',True),('rejected_terminal_status_qualified',True),
                   ('same_client_worker_binary',1),('owner_stdin_unchanged',False),('real_process_and_protocol_join',False),
                   ('fixture_config_removed_after_join',False),('uid',False),('source_commit','0'*40),('binary_sha256','0'*64),('backend','podman')]
        for k,v in mutations:
            with self.subTest(field=k,value=v):q=copy.deepcopy(r);q[k]=v;self.rejected(q)
        q=copy.deepcopy(r);q['extra_authority']=True;self.rejected(q)
        for flag in ['started','normal_exit','io_complete']:
            q=copy.deepcopy(r);q['ssh_peer']['outcomes'][0][flag]=False;self.rejected(q)
        for flag in ['context_cancelled','forced_join']:
            q=copy.deepcopy(r);q['ssh_peer']['outcomes'][0][flag]=True;self.rejected(q)
        for k,v in [('connections',5),('authenticated',False),('exec_accepted',3),('completed',3),('active',1),('rejected_requests',1),('worker_exits',[1,0,1,0])]:
            q=copy.deepcopy(r);q['ssh_peer'][k]=v;self.rejected(q)

    def test_intake_failure_cannot_replace_actual_work_or_capability(self):
        r,_,_=fixture()
        for index,key,value in [(0,'no_state_allocated',False),(1,'transaction_count',True),(2,'owner_exit',0),(3,'manual_patch_replayed',False),
                                (3,'transaction_count',1),(3,'verified_guest_exit',1),(4,'verified_guest_exit',True),(4,'owner_exit',7),
                                (4,'nonce','2'*32),(4,'resources_restored',False)]:
            q=copy.deepcopy(r);q['cases'][index][key]=value;self.rejected(q)
        q=copy.deepcopy(r);q['cases'].pop();self.rejected(q)
        q=copy.deepcopy(r);q['journals'][1]['transactions'].pop();self.rejected(q)
        q=copy.deepcopy(r);q['journals'][2]['transactions'][0]['transaction']=q['journals'][0]['transactions'][0]['transaction'];self.rejected(q)
        q=copy.deepcopy(r);q['journals'][2]['transactions'][1]['done']=1;self.rejected(q)
        q=copy.deepcopy(r);q['journals'][0]['transactions'][0]['intent_base64']=base64.b64encode(b'{"transaction":"bad","image":"bad"}').decode();self.rejected(q)
        q=copy.deepcopy(r);raw=base64.b64decode(q['journals'][0]['transactions'][0]['intent_base64']);q['journals'][0]['transactions'][0]['intent_base64']=base64.b64encode(raw.replace(b'"version":1',b'"version":1,"version":1')).decode();self.rejected(q)

    def test_original_streams_hashes_footer_and_replayer_are_required(self):
        r,s,b=fixture()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            for row,code in zip(r['cases'][3:],[0,7]):
                out=b'ANV_REVIEWED_CONFINEMENT_OK\nANV_REVIEWED_ARCH=amd64\nANV_REVIEWED_FINITE_STDIN_EOF\nANV_REVIEWED_CREATED_TEST\nPASS\n'+('reviewed patch exported (agent exit status '+str(code)+'; text-100644 convention; original modes unverified)\n').encode()
                err=b'ANV_REVIEWED_FINITE_STDERR\n';raw=b'synthetic patch bytes'
                (root/row['patch_path']).write_bytes(raw);(root/('remote-'+row['case']+'.stdout')).write_bytes(out);(root/('remote-'+row['case']+'.stderr')).write_bytes(err)
                row.update(patch_sha256=hashlib.sha256(raw).hexdigest(),stdout_sha256=hashlib.sha256(out).hexdigest(),stderr_sha256=hashlib.sha256(err).hexdigest())
            # The real patch oracle has its own full replay controls. Here the
            # spy proves this adapter actually calls it for both original bytes.
            with patch('reviewed_candidate.replay_patch') as replay:
                receipt.verify_files(r,root,s,b,'docker',lambda *_:b'producer',0,'c'*40);self.assertEqual(replay.call_count,2)
            with self.assertRaises(ValueError):receipt.verify_files(r,root,s,b,'docker',lambda *_:b'producer',1,'c'*40)
            changed=root/'remote-full.stdout';changed.write_bytes(changed.read_bytes()+b'extra\n')
            with self.assertRaises(ValueError):receipt.verify_files(r,root,s,b,'docker',lambda *_:b'producer',0,'c'*40)
            r['cases'][3]['stdout_sha256']=hashlib.sha256(changed.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):receipt.verify_files(r,root,s,b,'docker',lambda *_:b'producer',0,'c'*40)

    def test_optimization_refuses(self):
        p=subprocess.run([sys.executable,'-O','-c','import remote_receipt'],cwd=Path(__file__).parent,capture_output=True)
        self.assertNotEqual(p.returncode,0)

    def test_remote_publication_failure_latches_false(self):
        import reviewed_controls
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);report={'qualification_pass':True};real=os.fsync;failed=False
            def once(fd):
                nonlocal failed
                if not failed:failed=True;raise OSError('synthetic remote storage failure')
                return real(fd)
            with patch.object(reviewed_controls.os,'fsync',side_effect=once):
                with self.assertRaises(OSError):reviewed_controls.publish_evidence(root,os.getuid(),os.getgid(),report,report_name='remote-work.json',allowed_names=set())
            stored=json.loads((root/'remote-work.json').read_bytes())
            self.assertIs(stored['qualification_pass'],False);self.assertIs(stored['finite_evidence_publication_verified'],False)
