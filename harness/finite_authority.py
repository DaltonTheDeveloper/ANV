"""Closed report checks for actual finite owner post-run authority cases."""
import base64
import hashlib
import re

if not __debug__:
    raise RuntimeError('optimized finite authority validation refused')

PREFIX = b'ANV_REVIEWED_FINITE_STDIN_EOF\n'
PAYLOAD = b'ANV_FINITE_AUTHORITY_PUBLIC_OUTPUT=' + b'A' * 16384 + b'\n'
REFUSAL = b'ANV: operation refused (invalid input, permissions, or incomplete feature)\n'


def validate_finite_authority_row(row):
    assert type(row['projected']) is bool
    assert row['mode'] in (['plan-change', 'signer-change'] if row['projected'] else ['plan-change'])
    finite = row['finite_owner_cli']
    assert 'verified_guest_exit_code' not in finite
    assert type(finite['expected_guest_exit_code']) is int and finite['expected_guest_exit_code'] == 0
    assert all(finite[k] is True for k in ['owner_authority_refused', 'patch_withheld'])
    assert 'patch_sha256' not in finite
    mutation = finite['authority_mutation']
    assert mutation['mode'] == row['mode'] and mutation['synced'] is True
    assert re.fullmatch(r'unix:[0-9]+:[0-9]+', mutation['identity'])
    for key in ['before_sha256', 'after_sha256']:
        assert re.fullmatch('[0-9a-f]{64}', mutation[key])
        assert row['authority_' + key] == mutation[key]
    assert mutation['before_sha256'] != mutation['after_sha256']
    pacing = finite['publication_pacing']
    for key in ['pipe_capacity_bytes', 'consumed_prefix_bytes', 'minimum_stdout_bytes']:
        assert type(pacing[key]) is int
    assert pacing['pipe_capacity_bytes'] == 4096
    assert pacing['consumed_prefix_bytes'] == len(PREFIX)
    assert pacing['minimum_stdout_bytes'] == 16384
    assert pacing['minimum_stdout_bytes'] > pacing['pipe_capacity_bytes'] + pacing['consumed_prefix_bytes']
    assert all(pacing[k] is True for k in ['no_stdout_drain_before_mutation', 'owner_stdout_eof', 'owner_stderr_eof', 'joined_without_force'])
    out = base64.b64decode(finite['captured_stdout'], validate=True)
    err = base64.b64decode(finite['captured_stderr'], validate=True)
    assert len(out) + len(err) <= 1 << 20
    arch = row['native_arch']
    assert arch in ['amd64', 'arm64']
    expected = PREFIX + PAYLOAD + b'ANV_REVIEWED_CONFINEMENT_OK\nANV_REVIEWED_MODE=full\nANV_REVIEWED_ARCH=' + arch.encode() + b'\nANV_FINITE_AUTHORITY_TESTS_PASS\nANV_REVIEWED_DONE\n'
    assert out == expected
    assert out.splitlines().count(b'ANV_REVIEWED_DONE') == 1
    assert b'reviewed patch exported' not in out + err
    assert err == b'ANV_REVIEWED_FINITE_STDERR\n' + REFUSAL
    assert finite['captured_stdout_sha256'] == hashlib.sha256(out).hexdigest()
    assert finite['captured_stderr_sha256'] == hashlib.sha256(err).hexdigest()
    return finite
