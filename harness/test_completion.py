"""Gate-integrity regressions; these unit fixtures are not native OS evidence."""
import copy
import json
import pathlib
import tempfile
import unittest
import subprocess
import sys
from unittest.mock import patch

import completion


class CompletionIntegrity(unittest.TestCase):
    def setUp(self):
        self.contract = json.loads((completion.ROOT / 'harness/COMPLETION_CONTRACT.json').read_text())
        self.release = json.loads((completion.ROOT / 'RELEASE_GATE.json').read_text())

    def run_fixture(self, contract, release):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'harness').mkdir()
            (root / 'harness/COMPLETION_CONTRACT.json').write_text(json.dumps(contract))
            (root / 'RELEASE_GATE.json').write_text(json.dumps(release))
            with patch.object(completion, 'ROOT', root):
                return completion.check()

    def test_missing_platform_gate_refused(self):
        self.contract['gates'] = [g for g in self.contract['gates'] if g['id'] != 'native:windows/arm64']
        with self.assertRaises(AssertionError):
            self.run_fixture(self.contract, self.release)

    def test_kind_and_platform_cannot_bypass_native_or_provider_checks(self):
        for target in ['native:windows/arm64', 'agent:darwin/arm64:podman:claude']:
            changed = copy.deepcopy(self.contract)
            gate = next(g for g in changed['gates'] if g['id'] == target)
            gate.update(kind='documentation', platform='all')
            with self.assertRaises(AssertionError):
                self.run_fixture(changed, self.release)

    def test_required_attack_list_cannot_be_removed(self):
        self.contract['required_attack_assertions'] = []
        with self.assertRaises(AssertionError):
            self.run_fixture(self.contract, self.release)

    def test_subset_cannot_be_release_ready(self):
        self.release.update(classification='READY_EXPERIMENTAL', release_ready=True)
        with self.assertRaises(AssertionError):
            self.run_fixture(self.contract, self.release)

    def test_source_change_invalidates_prior_proof(self):
        # Actual Git trees differ at these known production revisions.
        old = completion.source_digest('281986e7295972e5fb14badbfd5ba8766e57af3e')
        new = completion.source_digest('1267840ef9e55346ef42eb28856d4089ed101124')
        self.assertNotEqual(old, new)

    def test_optimized_python_cannot_disable_contract(self):
        result = subprocess.run([sys.executable, '-O', str(completion.ROOT / 'harness/completion.py'), '--require-complete'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('optimization', result.stderr)

    def test_backend_discovery_change_invalidates_prior_proof(self):
        # These real revisions differ in Podman discovery but not cmd/internal,
        # existing Docker harnesses or workflows. Its policy is part of proof.
        old = completion.source_digest('dc373ab909dcc58b2b9dbc8e22aa3aeaef9802b9')
        new = completion.source_digest('40dbb9dc079e800565ca53bff38c1e48773798a0')
        self.assertNotEqual(old, new)

    def test_each_candidate_verifier_dependency_invalidates_source_proof(self):
        # Real isolated Git trees differ only in one verifier dependency each;
        # an unchanged application cannot hide changed acceptance authority.
        import os
        names = ['verify_workspace_candidate.py', 'reviewed_candidate.py', 'test_reviewed_candidate.py', 'podman_work_pty.py']
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            environment = {'PATH': os.defpath, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
            def git(*args, data=None):
                return subprocess.check_output(['git', '-C', str(root), *args], input=data, env=environment).decode().strip()
            git('init', '--bare', '--template=', '-q')
            original = git('hash-object', '-w', '--stdin', data=b'original synthetic verifier\n')
            changed = git('hash-object', '-w', '--stdin', data=b'changed synthetic verifier\n')
            def tree(modified=None):
                entries = ''.join('100644 blob '+(changed if name == modified else original)+'\t'+name+'\n' for name in sorted(names))
                child = git('mktree', data=entries.encode())
                return git('mktree', data=('040000 tree '+child+'\tharness\n').encode())
            with patch.object(completion, 'ROOT', root):
                baseline = completion.source_digest(tree())
                for name in names:
                    with self.subTest(name=name):
                        self.assertNotEqual(completion.source_digest(tree(name)), baseline)

    def test_optimized_recovery_cannot_skip_acceptance_controls(self):
        # No argv or fixture: the guard must fail before reading paths or
        # creating processes/resources, rather than reaching argument parsing.
        result = subprocess.run([sys.executable, '-O', str(completion.ROOT / 'harness/workspace_recovery.py')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('Optimized Python cannot qualify workspace recovery', result.stderr)
        self.assertNotIn('not enough values to unpack', result.stderr)

    def test_optimized_service_cannot_skip_lifecycle_controls(self):
        for file, message in [('podman_service_lifecycle.py', 'Optimized Python cannot qualify controlled service lifecycle'),
                              ('prepare_podman_ci.py', 'Optimized Python cannot prepare the controlled service fixture'),
                              ('podman_work_pty.py', 'Optimized Python cannot qualify Podman terminal work')]:
            result = subprocess.run([sys.executable, '-O', str(completion.ROOT / 'harness' / file)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(message, result.stderr)


if __name__ == '__main__':
    unittest.main()
