"""Synthetic relationship controls; no native, status or cleanup authority."""
import base64
import copy
import hashlib
import json
import unittest

from podman_rejected_receipt import validate_rejected_row


def rejected_row():
    tx='a'*32
    kinds=['intent','provider-gates-begin','provider-work-begin','exec-terminal-ack','pause-begin','pause-ack','work-seal','container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
    records=[]; previous_file=''; previous_sha=''
    for i,kind in enumerate(kinds):
        identity='unix:1:'+str(i+1)
        record={'domain':'ANV-PODMAN-WORKSPACE-JOURNAL-2','sequence':i,'file_identity':identity,'previous_file_identity':previous_file,'previous_sha256':previous_sha,'kind':kind}
        if i==0: record['intent']={'binding':{'transaction':tx,'image':'sha256:'+'b'*64}}
        raw=json.dumps(record,separators=(',',':')).encode();records.append(base64.b64encode(raw).decode());previous_file,previous_sha=identity,hashlib.sha256(raw).hexdigest()
    diagnostic=('ANV: guard refused: Podman result policy refusal; Podman transaction '+tx+' returned no result; exact cleanup completed; no reviewed files or guest status returned\n').encode()
    proof={k:True for k in ['owner_stdout_empty','unused_owner_stdin_writer_held_open','real_output_eof_and_process_join','owner_result_refused','patch_withheld','cleanup_completed','exact_resource_sets_restored']}
    proof.update(transaction=tx,runtime_state='/synthetic/state',owner_cli_exit_code=1,guest_status_returned=False,captured_stdout='',captured_stdout_sha256=hashlib.sha256(b'').hexdigest(),captured_stderr=base64.b64encode(diagnostic).decode(),captured_stderr_sha256=hashlib.sha256(diagnostic).hexdigest(),records=records)
    row={k:True for k in ['success','source_retained','exact_resource_sets_restored','cleanup_completed','owner_result_refused','patch_withheld']}
    row.update(projected=True,mode='rejected-130',expected_rejected_exit_code=130,exit_code=1,exit_code_role='owner-refusal-not-guest-status',guest_status_returned=False,error=False,transaction=tx,runtime_state='/synthetic/state',records=records,finite_rejected_owner_cli=proof)
    return row


class RejectedReceiptTests(unittest.TestCase):
    def test_closed_component_receipt(self):
        for mode,code in [('rejected-125',125),('rejected-130',130),('rejected-255',255)]:
            row=rejected_row();row.update(mode=mode,expected_rejected_exit_code=code);validate_rejected_row(row,'sha256:'+'b'*64)

    def test_result_or_incomplete_cleanup_refused(self):
        for mode in ['guest-status','verified-status','patch','result-map','output','wrong-exit','eof','cleanup','records','tail','wrong-tx']:
            with self.subTest(mode=mode):
                row=copy.deepcopy(rejected_row());proof=row['finite_rejected_owner_cli']
                if mode=='guest-status':row['guest_status_returned']=True
                elif mode=='verified-status':proof['verified_guest_exit_code']=130
                elif mode=='patch':row['patch_sha256']='b'*64
                elif mode=='result-map':proof['files']={}
                elif mode=='output':proof['captured_stdout']=base64.b64encode(b'guest').decode()
                elif mode=='wrong-exit':row['exit_code']=130
                elif mode=='eof':proof['real_output_eof_and_process_join']=False
                elif mode=='cleanup':row['cleanup_completed']=False
                elif mode=='records':proof['records']=proof['records'][:-1]
                elif mode=='wrong-tx':proof['transaction']='b'*32
                else:row['records']=row['records'][:-1]
                with self.assertRaises(AssertionError):validate_rejected_row(row,'sha256:'+'b'*64)


    def test_coherently_relinked_binding_mutations(self):
        from podman_cleanup_receipt import _record_chain
        for mode in ['image','transaction']:
            with self.subTest(mode=mode):
                row=rejected_row();proof=row['finite_rejected_owner_cli']
                records=[json.loads(base64.b64decode(raw)) for raw in row['records']]
                if mode=='image':records[0]['intent']['binding']['image']='sha256:'+'c'*64
                else:
                    row['transaction']=proof['transaction']='not-canonical'
                    records[0]['intent']['binding']['transaction']=row['transaction']
                    diagnostic=base64.b64decode(proof['captured_stderr']).replace(('a'*32).encode(),b'not-canonical')
                    proof['captured_stderr']=base64.b64encode(diagnostic).decode()
                    proof['captured_stderr_sha256']=hashlib.sha256(diagnostic).hexdigest()
                relinked=[];previous_file='';previous_sha=''
                for record in records:
                    record['previous_file_identity'],record['previous_sha256']=previous_file,previous_sha
                    raw=json.dumps(record,separators=(',',':')).encode();relinked.append(base64.b64encode(raw).decode())
                    previous_file,previous_sha=record['file_identity'],hashlib.sha256(raw).hexdigest()
                row['records']=proof['records']=relinked
                _record_chain(relinked) # hash links pass; the binding must still fail
                with self.assertRaises(AssertionError):validate_rejected_row(row,'sha256:'+'b'*64)


if __name__=='__main__':unittest.main()
