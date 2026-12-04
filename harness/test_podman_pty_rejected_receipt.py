"""Synthetic receipt relationships only; no native/terminal/cleanup authority."""
import base64
import copy
import hashlib
import json
import unittest

from podman_pty_rejected_receipt import validate_pty_rejected_row
from podman_work_pty import authority_modes, work_classification, assert_no_owner_result

IMAGE = 'sha256:'+'b'*64


def encode_records(records):
    result = []
    previous_file = previous_sha = ''
    for i, record in enumerate(records):
        identity = 'unix:1:'+str(i+1)
        record.update(domain='ANV-PODMAN-WORKSPACE-JOURNAL-2', sequence=i,
                      file_identity=identity, previous_file_identity=previous_file, previous_sha256=previous_sha)
        raw = json.dumps(record, separators=(',', ':')).encode()
        result.append(base64.b64encode(raw).decode())
        previous_file, previous_sha = identity, hashlib.sha256(raw).hexdigest()
    return result


def receipt():
    tx, execution = 'a'*32, 'c'*64
    kinds = ['intent','provider-gates-begin','provider-work-begin','exec-create-ack','exec-start-begin',
             'exec-resize-begin','exec-resize-ack','exec-resize-begin','exec-resize-ack',
             'exec-terminal-ack','pause-begin','pause-ack','work-seal','container-remove-begin',
             'container-remove-ack','container-absent','volume-remove-begin','volume-remove-ack','volume-absent','done']
    records = [{'kind': k, 'execution_id': execution} for k in kinds]
    records[0]['intent'] = {'binding': {'transaction': tx, 'image': IMAGE}}
    diagnostic = ('ANV: guard refused: Podman result policy refusal; Podman transaction '+tx+' returned no result; exact cleanup completed; no reviewed files or guest status returned\n').encode()
    row = {k: True for k in ['success','source_retained','exact_resource_sets_restored','cleanup_completed','owner_result_refused','patch_withheld','live_terminal_bytes_already_streamed']}
    row.update(transaction=tx, projected=True, mode='rejected-130', expected_rejected_exit_code=130,
               guest_status_returned=False, error=False, exit_code=1, owner_cli_exit_code=1,
               exit_code_role='owner-refusal-not-guest-status', owner_cli_stderr=base64.b64encode(diagnostic).decode(),
               owner_cli_stderr_sha256=hashlib.sha256(diagnostic).hexdigest(), records=encode_records(records))
    return row


class PTYRejectedReceiptTests(unittest.TestCase):
    def test_closed_component_receipt(self):
        for code in [125,130,255]:
            row = receipt()
            row.update(mode='rejected-'+str(code), expected_rejected_exit_code=code)
            validate_pty_rejected_row(row, IMAGE)

    def test_result_or_incomplete_proof_refused(self):
        for mode in ['status','patch','files','output-recall','cleanup','owner-exit','bool-exit','diagnostic','tail','raw-link','resize-id','resize-pair','image','transaction']:
            with self.subTest(mode=mode):
                row = copy.deepcopy(receipt())
                records = [json.loads(base64.b64decode(r)) for r in row['records']]
                if mode == 'status': row['guest_status_returned'] = True
                elif mode == 'patch': row['patch_sha256'] = 'd'*64
                elif mode == 'files': row['files'] = {}
                elif mode == 'output-recall': row['live_terminal_bytes_already_streamed'] = False
                elif mode == 'cleanup': row['cleanup_completed'] = False
                elif mode == 'owner-exit': row['owner_cli_exit_code'] = 130
                elif mode == 'bool-exit': row['exit_code'] = True
                elif mode == 'diagnostic': row['owner_cli_stderr'] = base64.b64encode(b'guest claims cleanup').decode()
                elif mode == 'raw-link': row['records'][4] = row['records'][3]
                else:
                    if mode == 'tail': records.pop()
                    elif mode == 'resize-id': records[6]['execution_id'] = 'd'*64
                    elif mode == 'resize-pair': records[6]['kind'] = 'exec-resize-begin'
                    elif mode == 'image': records[0]['intent']['binding']['image'] = 'sha256:'+'e'*64
                    elif mode == 'transaction': records[0]['intent']['binding']['transaction'] = 'e'*32
                    row['records'] = encode_records(records)
                with self.assertRaises((AssertionError, StopIteration)):
                    validate_pty_rejected_row(row, IMAGE)

    def test_driver_modes_and_no_status_footer(self):
        for shard in ['pty-legacy-rejected','pty-signed-rejected']:
            self.assertEqual(authority_modes(shard), ['rejected-125','rejected-130','rejected-255'])
            self.assertEqual(work_classification(shard), 'ACTUAL_NATIVE_PODMAN_PTY_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY')
        self.assertEqual(authority_modes('pty-signed'), ['full','stream-failure'])
        assert_no_owner_result(b'live guest bytes already displayed\n')
        for marker in [b'PTY session completed;', b'PTY session ended;', b'reviewed patch exported', b'verified agent exit status', b'agent exit status']:
            with self.assertRaises(AssertionError): assert_no_owner_result(marker)


if __name__ == '__main__':
    unittest.main()
