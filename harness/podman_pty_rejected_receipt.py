"""PTY terminal policy refusal with original exact cleanup; no status/result grant."""
if not __debug__:
    raise RuntimeError('optimized PTY rejected-result validation refused')

import base64
import hashlib
import re

from podman_cleanup_receipt import _record_chain

CLASSIFICATION = 'ACTUAL_NATIVE_PODMAN_PTY_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY'
EXPECTED = {'rejected-125': 125, 'rejected-130': 130, 'rejected-255': 255}


def validate_pty_rejected_row(row, image):
    assert type(row['transaction']) is str and re.fullmatch('[0-9a-f]{32}', row['transaction'])
    assert type(image) is str and re.fullmatch('sha256:[0-9a-f]{64}', image)
    assert type(row['projected']) is bool and row['mode'] in EXPECTED
    assert type(row['expected_rejected_exit_code']) is int and row['expected_rejected_exit_code'] == EXPECTED[row['mode']]
    assert row['guest_status_returned'] is False and row['error'] is False
    assert all(row[k] is True for k in ['success', 'source_retained', 'exact_resource_sets_restored', 'cleanup_completed', 'owner_result_refused', 'patch_withheld', 'live_terminal_bytes_already_streamed'])
    assert type(row['exit_code']) is int and row['exit_code'] == 1 and type(row['owner_cli_exit_code']) is int and row['owner_cli_exit_code'] == 1
    assert row['exit_code_role'] == 'owner-refusal-not-guest-status'
    assert all(k not in row for k in ['verified_guest_exit_code', 'guest_exit_status', 'patch_sha256', 'manual_patch_tree_verified', 'files', 'owner_verified_status_footer_observed'])
    assert type(row['owner_cli_stderr']) is str and len(row['owner_cli_stderr']) <= 8192*4//3+8
    diagnostic = base64.b64decode(row['owner_cli_stderr'], validate=True)
    expected = ('ANV: guard refused: Podman result policy refusal; Podman transaction '+row['transaction']+' returned no result; exact cleanup completed; no reviewed files or guest status returned\n').encode()
    assert diagnostic == expected and hashlib.sha256(diagnostic).hexdigest() == row['owner_cli_stderr_sha256']
    _, records = _record_chain(row['records'])
    assert records[0]['intent']['binding']['transaction'] == row['transaction'] and records[0]['intent']['binding']['image'] == image
    assert records[2]['kind'] == 'provider-work-begin'
    assert [r['kind'] for r in records[-11:]] == ['exec-terminal-ack', 'pause-begin', 'pause-ack', 'work-seal', 'container-remove-begin', 'container-remove-ack', 'container-absent', 'volume-remove-begin', 'volume-remove-ack', 'volume-absent', 'done']
    controls = [r for r in records if r['kind'].startswith('exec-resize-')]
    assert 4 <= len(controls) <= 32 and len(controls) % 2 == 0
    agent = [r for r in records if r['kind'] == 'exec-create-ack'][-1]
    start = next(r['sequence'] for r in records if r['kind'] == 'exec-start-begin' and r['sequence'] > agent['sequence'])
    stop = records[-11]['sequence']
    for before, after in zip(controls[::2], controls[1::2]):
        assert before['kind'] == 'exec-resize-begin' and after['kind'] == 'exec-resize-ack'
        assert before['execution_id'] == after['execution_id'] == agent['execution_id'] and after['sequence'] == before['sequence']+1
        assert start < before['sequence'] < after['sequence'] < stop
    return row
