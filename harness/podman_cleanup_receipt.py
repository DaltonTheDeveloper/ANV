"""Bounded receipts for actual owner cleanup-only CLI acceptance."""
import base64
import hashlib
import json
import re

if not __debug__:
    raise RuntimeError('optimized cleanup receipt validation refused')

UNSPENT_REFUSAL = b'ANV: guard refused: Podman recovery requires an unspent complete cleanup seal\n'


def validate_cleanup_receipt(receipt, transaction, success):
    assert re.fullmatch('[0-9a-f]{32}', transaction)
    assert receipt['transaction'] == transaction and type(receipt['success']) is bool and receipt['success'] is success
    assert type(receipt['owner_cli_exit_code']) is int and receipt['owner_cli_exit_code'] == (0 if success else 1)
    assert receipt['unused_owner_stdin_writer_held_open'] is True and receipt['real_output_eof_and_process_join'] is True
    assert type(receipt['stdout']) is str and type(receipt['stderr']) is str and len(receipt['stdout'])+len(receipt['stderr']) <= 8192*4//3+8
    out = base64.b64decode(receipt['stdout'], validate=True)
    err = base64.b64decode(receipt['stderr'], validate=True)
    assert len(out) + len(err) <= 8192
    assert hashlib.sha256(out).hexdigest() == receipt['stdout_sha256'] and hashlib.sha256(err).hexdigest() == receipt['stderr_sha256']
    if success:
        assert out == ('Podman cleanup-only recovery completed for transaction '+transaction+'; no files, output or guest status recovered\n').encode() and err == b''
    else:
        assert out == b'' and err.startswith(b'ANV: guard refused') and err.count(b'\n') == 1 and err.endswith(b'\n')
    return out, err


def _record_chain(encoded):
    # These report checks bind the exact captured bytes and typed chain fields.
    # Native filesystem/semantic authority remains the actual Go journal loader.
    assert type(encoded) is list and 1 <= len(encoded) <= 128
    raw_records=[]; records=[]; previous_file=''; previous_sha=''; identities=set()
    def unique_object(pairs):
        result=dict(pairs)
        assert len(result)==len(pairs)
        return result
    for sequence,value in enumerate(encoded):
        assert type(value) is str and 0 < len(value) <= 20480*4//3+8
        raw=base64.b64decode(value,validate=True)
        assert 0 < len(raw) <= 20480
        record=json.loads(raw,object_pairs_hook=unique_object)
        assert type(record) is dict and record['domain']=='ANV-PODMAN-WORKSPACE-JOURNAL-2'
        assert type(record['sequence']) is int and record['sequence']==sequence
        identity=record['file_identity']
        assert type(identity) is str and len(identity)<128 and re.fullmatch(r'unix:(?:0|[1-9][0-9]{0,19}):(?:0|[1-9][0-9]{0,19})',identity)
        assert all(int(part)<1<<64 for part in identity.split(':')[1:]) and identity not in identities
        assert type(record['previous_file_identity']) is str and record['previous_file_identity']==previous_file
        assert type(record['previous_sha256']) is str and record['previous_sha256']==previous_sha
        assert type(record['kind']) is str and len(raw)<=(20480 if record['kind']=='start-ack-native' else 4096)
        raw_records.append(raw);records.append(record);identities.add(identity)
        previous_file,previous_sha=identity,hashlib.sha256(raw).hexdigest()
    assert sum(map(len,raw_records))<=2<<20
    return raw_records,records


def validate_recovery_cases(work, image, cli_sha256):
    assert work['cleanup_only_owner_cli_sha256'] == cli_sha256
    cases = work['cleanup_only_recovery_cases']
    assert [row['mode'] for row in cases] == ['internal-child', 'canonical-owner-cli']
    assert cases[0]['transaction'] != cases[1]['transaction']
    for row in cases:
        assert all(row[k] is True for k in ['source_free', 'success', 'done_records_resources_unchanged'])
        sealed_raw,sealed = _record_chain(row['sealed_records'])
        done_raw,done = _record_chain(row['done_records'])
        assert done_raw[:len(sealed_raw)] == sealed_raw and sealed[-1]['kind'] == 'work-seal'
        assert not any(r['kind'] == 'container-remove-begin' for r in sealed)
        assert [r['kind'] for r in done[len(sealed):]] == ['container-remove-begin', 'container-remove-ack', 'container-absent', 'volume-remove-begin', 'volume-remove-ack', 'volume-absent', 'done']
        binding = sealed[0]['intent']['binding']
        assert binding['transaction'] == row['transaction'] and binding['image'] == image
        if row['mode'] == 'canonical-owner-cli':
            assert row['active_lease_records_resources_unchanged'] is True
            validate_cleanup_receipt(row['active_lease_refusal'], row['transaction'], False)
            validate_cleanup_receipt(row['owner_cli_success'], row['transaction'], True)
            _, err = validate_cleanup_receipt(row['spent_refusal'], row['transaction'], False)
            assert err == UNSPENT_REFUSAL
    return cases
