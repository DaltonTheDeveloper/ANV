"""Real successful receipt replay and adversarial artifact-link controls."""
import copy
import io
import json
from pathlib import Path
import unittest
import zipfile

from reviewed_candidate import reviewed_report
from verify_workspace_candidate import git_blob, sha, verify

ROOT = Path(__file__).resolve().parent.parent
SOURCE = '9f8101eb89155b6db7085f67c88bd87d07155f82'


class ReviewedCandidateControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with zipfile.ZipFile(ROOT / 'harness/evidence/133-amd64-complete.zip') as archive:
            cls.members = {name: archive.read(name) for name in archive.namelist()}
        cls.report = json.loads(cls.members['reviewed.json'])

    def check(self, report=None, members=None, digest=None):
        files = dict(self.members if members is None else members)
        files['reviewed.json'] = json.dumps(self.report if report is None else report).encode()
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w') as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        with zipfile.ZipFile(io.BytesIO(output.getvalue())) as archive:
            return reviewed_report(archive, 'amd64', SOURCE,
                                   self.report['binary_sha256'] if digest is None else digest, git_blob)

    def test_actual_amd64_receipt_and_all_eight_patch_trees(self):
        _, report = self.check()
        self.assertTrue(report['qualification_pass'])
        self.assertEqual(len(report['cases']), 21)

    def test_source_status_and_typed_identity_links(self):
        changes = [dict(qualification_pass=False), dict(qualification_pass=1),
                   dict(source_commit='0' * 40), dict(source_tree='0' * 40),
                   dict(driver_sha256='0' * 64), dict(full_product_completion=True),
                   dict(failure={}), dict(finite_evidence_publication_verified=False),
                   dict(image_id='sha256:' + '0' * 64), dict(native_primitive_log_sha256='0' * 64),
                   dict(host=dict(self.report['host'], uid=False)),
                   dict(host=dict(self.report['host'], machine='aarch64'))]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(AssertionError):
                self.check(dict(self.report, **change))
        with self.assertRaises(AssertionError):
            self.check(digest='0' * 64)

    def test_exact_case_set_and_completed_row_contract(self):
        for mutation in ['remove', 'duplicate', 'order', 'bool-code', 'retention', 'eof', 'projected',
                         'failed', 'transcript', 'termios', 'negative-status', 'writer-cid']:
            report = copy.deepcopy(self.report); cases = report['cases']
            if mutation == 'remove': cases.pop()
            elif mutation == 'duplicate': cases[1] = copy.deepcopy(cases[0])
            elif mutation == 'order': cases[0], cases[1] = cases[1], cases[0]
            elif mutation == 'bool-code': cases[0]['exit_code'] = False
            elif mutation == 'retention': cases[0]['original_source_retained'] = False
            elif mutation == 'eof': cases[0]['complete_transcript_eof_verified'] = False
            elif mutation == 'projected': cases[0]['projected'] = 0
            elif mutation == 'failed': cases[0]['failed'] = False
            elif mutation == 'transcript': cases[0]['stdout_sha256'] = '0' * 64
            elif mutation == 'termios': cases[3]['original_termios_restored'] = None
            elif mutation == 'negative-status': cases[8]['exit_code'] = 0
            elif mutation == 'writer-cid': cases[2]['writer_freeze_control']['exact_cid'] = '0' * 64
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                self.check(report)

    def test_member_raw_transcript_and_patch_corruption(self):
        for mutation in ['negative-patch', 'extra', 'missing', 'raw', 'truncated', 'unsigned-status',
                         'wrong-refusal', 'patch-content', 'patch-host-path', 'patch-anv', 'patch-mode']:
            files = self.members.copy(); report = copy.deepcopy(self.report)
            if mutation == 'negative-patch': files['symlink.patch'] = b''
            elif mutation == 'extra': files['unexpected'] = b''
            elif mutation == 'missing': del files['noop.patch']
            elif mutation == 'raw': files['guest-mountinfo.raw'] += b'corrupt'
            elif mutation == 'truncated': files['legacy-full.stdout'] = b''
            elif mutation == 'unsigned-status':
                files['signed-full.stderr'] = b''; report['cases'][1]['stderr_sha256'] = sha(b'')
            elif mutation == 'wrong-refusal':
                files['symlink.stderr'] = files['symlink.stderr'].replace(b'candidate read', b'running custody')
                report['cases'][11]['stderr_sha256'] = sha(files['symlink.stderr'])
            else:
                patch = files['legacy-full.patch']
                if mutation == 'patch-content': patch = patch.replace(b'+nested\n', b'+changed\n')
                elif mutation == 'patch-host-path': patch = patch.replace(b'nested/note.txt', b'../../escape')
                elif mutation == 'patch-anv': patch += b'diff --git a/.anv b/.anv\n'
                elif mutation == 'patch-mode': patch = patch.replace(b'100644', b'120000', 1)
                files['legacy-full.patch'] = patch; report['cases'][0]['patch_sha256'] = sha(patch)
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                self.check(report, files)

    def test_incomplete_actual_arm64_cannot_qualify(self):
        with zipfile.ZipFile(ROOT / 'harness/evidence/133-arm64-incomplete.zip') as archive:
            report = json.loads(archive.read('reviewed.json'))
            with self.assertRaises(AssertionError):
                reviewed_report(archive, 'arm64', SOURCE, report['binary_sha256'], git_blob)

    def test_repaired_hash_marker_footer_and_writer_impostors(self):
        changes = [('legacy-full', b'ANV_REVIEWED_CONFINEMENT_OK', b'ANV_REVIEWED_CONFINEMENT_OK_BROKEN'),
                   ('legacy-full', b'ANV_REVIEWED_MODE=full', b'ANV_REVIEWED_MODE=full-broken'),
                   ('legacy-full', b'ANV_REVIEWED_ARCH=amd64', b'ANV_REVIEWED_ARCH=amd64-broken'),
                   ('legacy-full', b'ANV_REVIEWED_DONE', b'ANV_REVIEWED_DONE_BROKEN'),
                   ('signed-background', b'ANV_REVIEWED_READY', b'ANV_REVIEWED_READY_BROKEN'),
                   ('legacy-pty', b'ANV_REVIEWED_TTY_SUBPROCESS', b'ANV_REVIEWED_TTY_SUBPROCESS_BROKEN'),
                   ('legacy-full', b'ANV_REVIEWED_CREATED_TEST', b'ANV_REVIEWED_CREATED_TEST_FAILED'),
                   ('legacy-full', b'PASS', b'BYPASS'),
                   ('legacy-full', b'agent exit status 0', b'agent exit status 124'),
                   ('legacy-pty', b'guest exit status unverified', b'guest exit status unverified; ALSO verified0')]
        for name, before, after in changes:
            files = self.members.copy(); report = copy.deepcopy(self.report)
            self.assertIn(before, files[name + '.stdout'])
            files[name + '.stdout'] = files[name + '.stdout'].replace(before, after)
            row = next(row for row in report['cases'] if row['case'] == name)
            row['stdout_sha256'] = sha(files[name + '.stdout'])
            with self.subTest(name=name, before=before), self.assertRaises(AssertionError):
                self.check(report, files)
        report = copy.deepcopy(self.report)
        writer = report['cases'][2]['writer_freeze_control']
        writer.update(moving_values=['1', '2'], paused_values=['100'] * 3, resumed_values=['1', '2'])
        with self.assertRaises(AssertionError):
            self.check(report)

    def test_reviewed_role_is_all_or_nothing(self):
        # Reject role shape before source archives or downloaded binaries exist.
        artifacts = [dict(id=i + 1, name=name, run_id=run, digest='sha256:' + '0' * 64)
                     for i, (name, run) in enumerate(
                         [(f'native-core-{system}-{arch}', 1) for system in ['linux', 'darwin', 'windows']
                          for arch in ['amd64', 'arm64']] + [('anv-six-native-development-candidate', 1)] +
                         [(f'pty-workspace-{arch}', 2) for arch in ['amd64', 'arm64']])]
        for reviewed_run, extra in [(3, []), (True, []), (1, []),
                                    (3, [dict(id=10, name='reviewed-workspace-amd64', run_id=3)])]:
            index = dict(source_commit=SOURCE, native_run=1, pty_run=2,
                         reviewed_run=reviewed_run, artifacts=artifacts + extra)
            with self.subTest(reviewed_run=reviewed_run, roles=len(extra)), self.assertRaises(AssertionError):
                verify(index, ROOT / 'nonexistent-synthetic-artifacts')


if __name__ == '__main__':
    unittest.main()
