"""Finite result-policy refusal with checked original cleanup; no result grant."""
if not __debug__:
    raise RuntimeError('optimized rejected-result validation refused')

import base64
import hashlib
import re

from podman_cleanup_receipt import _record_chain

CLASSIFICATION = 'ACTUAL_NATIVE_PODMAN_FINITE_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY'
EXPECTED = {'rejected-125': 125, 'rejected-130': 130, 'rejected-255': 255}


def validate_rejected_row(row, expected_image):
    assert type(row['transaction']) is str and re.fullmatch('[0-9a-f]{32}',row['transaction'])
    assert type(expected_image) is str and re.fullmatch('sha256:[0-9a-f]{64}',expected_image)
    assert type(row['projected']) is bool and row['mode'] in EXPECTED
    assert type(row['expected_rejected_exit_code']) is int and row['expected_rejected_exit_code'] == EXPECTED[row['mode']]
    assert row['exit_code_role'] == 'owner-refusal-not-guest-status' and type(row['exit_code']) is int and row['exit_code'] == 1
    assert row['guest_status_returned'] is False and row['error'] is False
    assert all(row[k] is True for k in ['success', 'source_retained', 'exact_resource_sets_restored', 'cleanup_completed', 'owner_result_refused', 'patch_withheld'])
    assert all(k not in row for k in ['patch_sha256', 'manual_patch_tree_verified', 'verified_guest_exit_code'])
    proof = row['finite_rejected_owner_cli']
    assert proof['transaction'] == row['transaction'] and proof['runtime_state'] == row['runtime_state']
    assert type(proof['owner_cli_exit_code']) is int and proof['owner_cli_exit_code'] == 1
    assert proof['guest_status_returned'] is False
    assert all(proof[k] is True for k in ['owner_stdout_empty', 'unused_owner_stdin_writer_held_open', 'real_output_eof_and_process_join', 'owner_result_refused', 'patch_withheld', 'cleanup_completed', 'exact_resource_sets_restored'])
    assert all(k not in proof for k in ['verified_guest_exit_code', 'guest_exit_status', 'patch_sha256', 'files'])
    assert proof['captured_stdout'] == '' and proof['captured_stdout_sha256'] == hashlib.sha256(b'').hexdigest()
    assert type(proof['captured_stderr']) is str and len(proof['captured_stderr']) <= 8192*4//3+8
    diagnostic = base64.b64decode(proof['captured_stderr'], validate=True)
    expected = ('ANV: guard refused: Podman result policy refusal; Podman transaction '+row['transaction']+' returned no result; exact cleanup completed; no reviewed files or guest status returned\n').encode()
    assert diagnostic == expected and hashlib.sha256(diagnostic).hexdigest() == proof['captured_stderr_sha256']
    raw, records = _record_chain(row['records'])
    nested, _ = _record_chain(proof['records'])
    assert raw == nested and records[0]['intent']['binding']['transaction'] == row['transaction']
    assert records[0]['intent']['binding']['image'] == expected_image
    assert records[2]['kind'] == 'provider-work-begin'
    assert not any(r['kind'].startswith('exec-resize-') for r in records)
    assert [r['kind'] for r in records[-11:]] == ['exec-terminal-ack', 'pause-begin', 'pause-ack', 'work-seal', 'container-remove-begin', 'container-remove-ack', 'container-absent', 'volume-remove-begin', 'volume-remove-ack', 'volume-absent', 'done']
    return proof
