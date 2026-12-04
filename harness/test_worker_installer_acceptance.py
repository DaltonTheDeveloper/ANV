"""Closed installer acceptance controls; no root/systemd/SSH qualification."""
import base64
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import worker_installer_acceptance as driver


class WorkerInstallerAcceptanceTests(unittest.TestCase):
    def fixture(self):
        description = {'kind': 'anv-public-worker-description-1', 'machine': '1'*32,
                       'boot': '11111111-1111-1111-1111-111111111111', 'architecture': 'amd64',
                       'worker_sha256': 'a'*64, 'config_sha256': 'b'*64, 'backend': 'docker',
                       'image': 'sha256:'+'c'*64}
        raw = json.dumps(description, separators=(',', ':')).encode()
        wire = b'\0\0\0\x0bssh-ed25519\0\0\0\x20'+b'\0'*32
        install = {'kind': 'anv-worker-install-result-1', 'configuration_prepared': True,
                   'activation_requested': True, 'service_active_observed': True,
                   'description_file': str(driver.DESCRIPTION), 'description_sha256': driver.sha(raw),
                   'host_key_wire_base64': base64.b64encode(wire).decode(), 'user': 'anvworker',
                   'listen_address': '127.0.0.1', 'port': 2222, 'image': description['image'],
                   'worker_sha256': description['worker_sha256'], 'service': driver.SERVICE,
                   'source_free_client_check_passed': False, 'provider_credentials_received': False,
                   'vm_no_share_qualified': False, 'full_product_completion': False}
        return install, raw

    def test_installer_receipt_requires_exact_activation_and_no_authority(self):
        install, _ = self.fixture()
        def validate(value):
            raw = (json.dumps(value, separators=(',', ':'))+'\n').encode()
            return driver.validate_install_result(raw, 'a'*64, 'sha256:'+'c'*64, 2222)
        self.assertEqual(validate(install), install)
        for field, bad in [('configuration_prepared', False), ('activation_requested', 1),
                           ('service_active_observed', False), ('source_free_client_check_passed', True),
                           ('provider_credentials_received', True), ('vm_no_share_qualified', True),
                           ('full_product_completion', True), ('worker_sha256', 'd'*64),
                           ('description_file', '/owner/untrusted-description'), ('listen_address', '0.0.0.0'),
                           ('port', True), ('host_key_wire_base64', 'invalid'), ('service', 'ssh.service')]:
            with self.subTest(field=field):
                mutated = copy.deepcopy(install)
                mutated[field] = bad
                with self.assertRaises((driver.Refused, ValueError, TypeError, UnicodeError)):
                    validate(mutated)
        for raw in [b'{}\nextra\n', b'{"kind":1,"kind":1}\n',
                    (json.dumps(dict(install, auth='synthetic-must-not-enter-receipt'))+'\n').encode()]:
            with self.assertRaises((driver.Refused, ValueError, TypeError)):
                driver.validate_install_result(raw, 'a'*64, 'sha256:'+'c'*64, 2222)

    def test_administrator_description_requires_digest_and_current_worker_bindings(self):
        install, raw = self.fixture()
        self.assertEqual(driver.validate_description(raw, install)['worker_sha256'], 'a'*64)
        for field, value in [('worker_sha256', 'd'*64), ('image', 'sha256:'+'d'*64), ('backend', 'podman'),
                             ('architecture', 'unknown'), ('boot', 'not-a-boot'), ('config_sha256', 'invalid')]:
            mutated = json.loads(raw)
            mutated[field] = value
            changed = json.dumps(mutated, separators=(',', ':')).encode()
            pinned = dict(install, description_sha256=driver.sha(changed))
            with self.subTest(field=field), self.assertRaises(driver.Refused):
                driver.validate_description(changed, pinned)
        for changed in [raw+b'\n', raw.replace(b'"kind":', b'"extra":1,"kind":', 1),
                        raw.replace(b'"kind":', b'"kind":"duplicate","kind":', 1)]:
            with self.assertRaises(driver.Refused):
                driver.validate_description(changed, dict(install, description_sha256=driver.sha(changed)))
        with self.assertRaises(driver.Refused):
            driver.validate_description(raw, dict(install, description_sha256='f'*64))

    def test_owner_commands_drop_ids_groups_privilege_and_close_environment(self):
        env = {'PATH': '/usr/bin:/bin', 'HOME': '/owned/home', 'USER': 'owner', 'LOGNAME': 'owner', 'LC_ALL': 'C'}
        command = ['/owned/anv-client', 'remote-keygen', '/owned/transport.key']
        argv = driver.owner_argv('/usr/bin/setpriv', '/usr/bin/env', 1001, 1002, env, command)
        self.assertEqual(argv[:10], ['/usr/bin/setpriv', '--reuid', '1001', '--regid', '1002',
                                    '--clear-groups', '--no-new-privs', '--', '/usr/bin/env', '-i'])
        self.assertEqual(argv[10:15], [key+'='+value for key, value in env.items()])
        self.assertEqual(argv[15:], command)
        for uid, gid, environment in [(0, 1002, env), (1001, 0, env),
                                      (1001, 1002, dict(env, INHERITED_SECRET='synthetic-private'))]:
            with self.assertRaises(driver.Refused):
                driver.owner_argv('/usr/bin/setpriv', '/usr/bin/env', uid, gid, environment, command)

    def test_public_transfer_uses_exclusive_fd_ownership_and_refuses_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root/'description.json'
            driver.create_owner_file(target, b'public description', 0o600, owner=(os.getuid(), os.getgid()))
            self.assertEqual(target.read_bytes(), b'public description')
            self.assertEqual(target.stat().st_uid, os.getuid())
            alias = root/'alias'
            alias.symlink_to(target)
            with self.assertRaises(OSError):
                driver.create_owner_file(alias, b'replacement', 0o600, owner=(os.getuid(), os.getgid()))
            self.assertEqual(target.read_bytes(), b'public description')

    def test_command_failure_metadata_retains_private_streams_without_authority(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(driver, 'protected_directory'):
            output = Path(temporary)
            accepted = driver.Acceptance(output, 1001, 1002, 'a'*64, 'b'*64, 'sha256:'+'c'*64, 'amd64')
            canary = b'synthetic-private-error-never-public'
            with mock.patch.object(driver, 'bounded_native_run', return_value=(1, {'stdout': b'', 'stderr': canary})):
                with self.assertRaises(driver.Refused):
                    accepted.command('owner-source-free-check', ['not-executed'], {}, timeout=1)
            accepted.publish(False)
            public = (output/'public-installer-acceptance.json').read_bytes()
            self.assertNotIn(canary, public)
            receipt = json.loads(public)
            self.assertEqual(receipt['classification'], 'REFUSED_NO_QUALIFICATION')
            self.assertEqual(receipt['commands'][0]['outcome'], 'exit-refused')
            self.assertEqual(receipt['commands'][0]['stderr_bytes'], len(canary))
            self.assertEqual(receipt['commands'][0]['stderr_sha256'], driver.sha(canary))
            self.assertEqual((accepted.admin/'owner-source-free-check.stderr').read_bytes(), canary)
            for name in ['ordinary_owner_source_free_check_passed', 'cleanup_authority', 'result_authority',
                         'uninstall_qualified', 'actual_model_executed', 'full_product_completion']:
                self.assertIs(receipt[name], False)

    def test_unknown_command_and_missing_steps_cannot_publish_pass(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(driver, 'protected_directory'):
            output = Path(temporary)
            accepted = driver.Acceptance(output, 1001, 1002, 'a'*64, 'b'*64, 'sha256:'+'c'*64, 'amd64')
            with mock.patch.object(driver, 'bounded_native_run', side_effect=TimeoutError):
                with self.assertRaises(driver.Refused):
                    accepted.command('product-installer', ['not-executed'], {}, timeout=1)
            self.assertEqual(accepted.commands[0], {'stage': 'product-installer', 'outcome': 'deadline-outcome-unknown', 'exit_code': None,
                                                  'installer_stage': 'unavailable'})
            accepted.stage = 'complete'
            with self.assertRaises(driver.Refused):
                accepted.publish(True)
            self.assertFalse((output/'public-installer-acceptance.json').exists())
            accepted.facts.update({name: True for name in driver.PASS_FACTS})
            with self.assertRaises(driver.Refused):
                accepted.publish(True)
            self.assertFalse((output/'public-installer-acceptance.json').exists())

    def test_installer_failure_stage_requires_complete_fixed_bytes_and_preserves_refusal(self):
        def template(stage):
            return ('Worker installation refused at '+stage+
                    '; created resources may remain; no automatic cleanup or worker qualification\n').encode()
        for stage in driver.INSTALLER_REFUSAL_STAGES:
            self.assertEqual(driver.installer_refusal_stage(1, b'', template(stage)), stage)
        exact = template('activation')
        canary = b'synthetic-private-stage-or-path-must-not-be-public'
        for code, stdout, stderr in [(0, b'', exact), (2, b'', exact), (True, b'', exact),
                                     (1, canary, exact), (1, b'', exact[:-1]), (1, b'', exact[:40]),
                                     (1, b'', exact+b'\n'), (1, b'', canary+exact),
                                     (1, b'', exact+canary), (1, b'', template(canary.decode())),
                                     (1, b'', template('preflight-unreviewed-stage'))]:
            self.assertEqual(driver.installer_refusal_stage(code, stdout, stderr), 'unavailable')
        for stderr, expected in [(exact, 'activation'), (template('preflight-unit-files'), 'preflight-unit-files'),
                                 (exact+canary, 'unavailable')]:
            with tempfile.TemporaryDirectory() as temporary, mock.patch.object(driver, 'protected_directory'):
                output = Path(temporary)
                accepted = driver.Acceptance(output, 1001, 1002, 'a'*64, 'b'*64, 'sha256:'+'c'*64, 'amd64')
                with mock.patch.object(driver, 'bounded_native_run', return_value=(1, {'stdout': b'', 'stderr': stderr})):
                    with self.assertRaises(driver.Refused):
                        accepted.command('product-installer', ['not-executed'], {}, timeout=1)
                accepted.publish(False)
                raw = (output/'public-installer-acceptance.json').read_bytes()
                self.assertNotIn(canary, raw)
                self.assertNotIn(exact, raw)
                receipt = json.loads(raw)
                entry = receipt['commands'][0]
                self.assertEqual(entry['installer_stage'], expected)
                self.assertEqual(entry['exit_code'], 1)
                self.assertEqual(entry['outcome'], 'exit-refused')
                self.assertEqual(entry['stderr_bytes'], len(stderr))
                self.assertEqual(entry['stderr_sha256'], driver.sha(stderr))
                self.assertEqual((accepted.admin/'product-installer.stderr').read_bytes(), stderr)
                self.assertEqual(receipt['classification'], 'REFUSED_NO_QUALIFICATION')
                for name in ['ordinary_owner_source_free_check_passed', 'result_authority', 'cleanup_authority', 'full_product_completion']:
                    self.assertIs(receipt[name], False)


if __name__ == '__main__':
    unittest.main()
