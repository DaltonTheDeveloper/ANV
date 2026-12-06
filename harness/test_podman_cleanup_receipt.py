"""Synthetic format controls, not native cleanup or provider evidence."""
import base64
import copy
import hashlib
import json
import unittest

from podman_cleanup_receipt import UNSPENT_REFUSAL, validate_cleanup_receipt, validate_recovery_cases


def cleanup_receipt(success=False, transaction='a'*32):
    out = ('Podman cleanup-only recovery completed for transaction '+transaction+'; no files, output or guest status recovered\n').encode() if success else b''
    err = b'' if success else UNSPENT_REFUSAL
    return {'transaction': transaction, 'success': success, 'owner_cli_exit_code': 0 if success else 1,
            'unused_owner_stdin_writer_held_open': True, 'real_output_eof_and_process_join': True,
            'stdout': base64.b64encode(out).decode(), 'stderr': base64.b64encode(err).decode(),
            'stdout_sha256': hashlib.sha256(out).hexdigest(), 'stderr_sha256': hashlib.sha256(err).hexdigest()}


class CleanupReceiptTests(unittest.TestCase):
    def test_success_and_policy_refusal(self):
        for success in [False, True]: validate_cleanup_receipt(cleanup_receipt(success), 'a'*32, success)

    def test_mismatched_owner_receipt_refused(self):
        for key, value in [('transaction', 'b'*32), ('success', True), ('owner_cli_exit_code', True),
                           ('unused_owner_stdin_writer_held_open', False), ('real_output_eof_and_process_join', False),
                           ('stdout', base64.b64encode(b'result').decode()), ('stderr_sha256', '0'*64)]:
            with self.subTest(key=key):
                row=copy.deepcopy(cleanup_receipt()); row[key]=value
                with self.assertRaises(AssertionError): validate_cleanup_receipt(row, 'a'*32, False)


    def recovery_cases(self):
        cases=[]
        image='sha256:'+'c'*64
        for mode,tx in [('internal-child','a'*32),('canonical-owner-cli','b'*32)]:
            sealed=[{'kind':'intent','sequence':0,'intent':{'binding':{'transaction':tx,'image':image}}},{'kind':'work-seal','sequence':1}]
            tail=['container-remove-begin','container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
            done=sealed+[{'kind':kind,'sequence':i+len(sealed)} for i,kind in enumerate(tail)]
            encoded=[]; previous_file=''; previous_sha=''
            for sequence,record in enumerate(done):
                identity='unix:1:'+str(sequence+1)
                record.update(domain='ANV-PODMAN-WORKSPACE-JOURNAL-2',file_identity=identity,previous_file_identity=previous_file,previous_sha256=previous_sha)
                raw=json.dumps(record,separators=(',',':')).encode()
                encoded.append(base64.b64encode(raw).decode())
                previous_file,previous_sha=identity,hashlib.sha256(raw).hexdigest()
            row={'mode':mode,'transaction':tx,'source_free':True,'success':True,'done_records_resources_unchanged':True,'sealed_records':encoded[:len(sealed)],'done_records':encoded}
            if mode=='canonical-owner-cli': row.update(active_lease_records_resources_unchanged=True,active_lease_refusal=cleanup_receipt(transaction=tx),owner_cli_success=cleanup_receipt(True,tx),spent_refusal=cleanup_receipt(transaction=tx))
            cases.append(row)
        return {'cleanup_only_owner_cli_sha256':'d'*64,'cleanup_only_recovery_cases':cases},image

    def test_recovery_chain_and_mutations(self):
        work,image=self.recovery_cases()
        validate_recovery_cases(work,image,'d'*64)
        for mode in ['binding','done-tail','sealed-prefix','resource-change','same-transaction','spent-lease-only','active-lease-success','raw-prefix','hash-link','boolean-sequence']:
            with self.subTest(mode=mode):
                report=copy.deepcopy(work);row=report['cleanup_only_recovery_cases'][1]
                if mode=='raw-prefix':
                    row['sealed_records'][0]=base64.b64encode(base64.b64decode(row['sealed_records'][0])+b' ').decode()
                elif mode in ['hash-link','boolean-sequence']:
                    for key in ['sealed_records','done_records']:
                        record=json.loads(base64.b64decode(row[key][1]))
                        if mode=='hash-link': record['previous_sha256']='0'*64
                        else: record['sequence']=True
                        row[key][1]=base64.b64encode(json.dumps(record).encode()).decode()
                elif mode in ['binding','done-tail','sealed-prefix']:
                    records=[json.loads(base64.b64decode(b)) for b in row['done_records']]
                    if mode=='binding': records[0]['intent']['binding']['image']='sha256:'+'f'*64
                    elif mode=='done-tail': records[-1]['kind']='work-seal'
                    else: records[1]['kind']='container-remove-begin'
                    row['done_records']=[base64.b64encode(json.dumps(r).encode()).decode() for r in records]
                elif mode=='resource-change': row['done_records_resources_unchanged']=False
                elif mode=='same-transaction': row['transaction']='a'*32
                elif mode=='active-lease-success': row['active_lease_refusal']=cleanup_receipt(True,'b'*32)
                else:
                    err=b'ANV: guard refused: synthetic lease only\n'
                    row['spent_refusal']['stderr']=base64.b64encode(err).decode()
                    row['spent_refusal']['stderr_sha256']=hashlib.sha256(err).hexdigest()
                with self.assertRaises(AssertionError): validate_recovery_cases(report,image,'d'*64)


if __name__ == '__main__':
    unittest.main()
