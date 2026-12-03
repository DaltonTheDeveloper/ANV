import base64
import hashlib
import unittest

from finite_authority import PREFIX, PAYLOAD, REFUSAL, validate_finite_authority_row


class FiniteAuthorityReportTests(unittest.TestCase):
    def row(self):
        out = PREFIX + PAYLOAD + b'ANV_REVIEWED_CONFINEMENT_OK\nANV_REVIEWED_MODE=full\nANV_REVIEWED_ARCH=amd64\nANV_FINITE_AUTHORITY_TESTS_PASS\nANV_REVIEWED_DONE\n'
        err = b'ANV_REVIEWED_FINITE_STDERR\n' + REFUSAL
        return {'native_arch': 'amd64', 'projected': True, 'mode': 'signer-change', 'authority_before_sha256': 'a'*64,
                'authority_after_sha256': 'b'*64, 'finite_owner_cli': {
                    'expected_guest_exit_code': 0, 'owner_authority_refused': True, 'patch_withheld': True,
                    'authority_mutation': {'mode': 'signer-change', 'synced': True, 'identity': 'unix:1:2', 'before_sha256': 'a'*64, 'after_sha256': 'b'*64},
                    'publication_pacing': {'pipe_capacity_bytes': 4096, 'consumed_prefix_bytes': len(PREFIX), 'minimum_stdout_bytes': 16384,
                        'no_stdout_drain_before_mutation': True, 'owner_stdout_eof': True, 'owner_stderr_eof': True, 'joined_without_force': True},
                    'captured_stdout': base64.b64encode(out).decode(), 'captured_stderr': base64.b64encode(err).decode(),
                    'captured_stdout_sha256': hashlib.sha256(out).hexdigest(), 'captured_stderr_sha256': hashlib.sha256(err).hexdigest()}}

    def test_closed_report(self):
        validate_finite_authority_row(self.row())

    def test_pacing_and_authority_mutations_refused(self):
        for key, value in [('pipe_capacity_bytes', 65536), ('consumed_prefix_bytes', 0),
                           ('minimum_stdout_bytes', 4097), ('owner_stdout_eof', False),
                           ('owner_stderr_eof', False), ('joined_without_force', False),
                           ('no_stdout_drain_before_mutation', False), ('pipe_capacity_bytes', True)]:
            with self.subTest(key=key, value=value):
                row = self.row(); row['finite_owner_cli']['publication_pacing'][key] = value
                with self.assertRaises(AssertionError): validate_finite_authority_row(row)
        for mode in ['unsynced', 'unchanged', 'legacy-signer', 'patch', 'truncated', 'footer', 'verified-status', 'nonzero-expected-status']:
            with self.subTest(mode=mode):
                row = self.row(); finite = row['finite_owner_cli']
                if mode == 'unsynced': finite['authority_mutation']['synced'] = False
                elif mode == 'unchanged': finite['authority_mutation']['after_sha256'] = 'a'*64
                elif mode == 'legacy-signer': row['projected'] = False
                elif mode == 'patch': finite['patch_sha256'] = 'a'*64
                elif mode == 'verified-status': finite['verified_guest_exit_code'] = 0
                elif mode == 'nonzero-expected-status': finite['expected_guest_exit_code'] = 1
                else:
                    out = PREFIX if mode == 'truncated' else PREFIX + PAYLOAD + b'ANV_REVIEWED_DONE\nreviewed patch exported\n'
                    finite['captured_stdout'] = base64.b64encode(out).decode()
                    finite['captured_stdout_sha256'] = hashlib.sha256(out).hexdigest()
                with self.assertRaises(AssertionError): validate_finite_authority_row(row)


if __name__ == '__main__':
    unittest.main()
