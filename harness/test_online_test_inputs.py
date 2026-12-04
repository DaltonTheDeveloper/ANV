import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock

import prepare_online_test_inputs as inputs


class OnlineTestInputTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)/'build'
        self.base.mkdir(mode=0o700)
        (self.base/'image.id').write_text('sha256:'+'a'*64+'\n')

    def addresses(self,*values):
        return [(socket.AF_INET,socket.SOCK_STREAM,6,'',(value,443)) for value in values]

    def test_public_preflight_never_reads_provider_environment(self):
        with mock.patch.object(sys,'argv',['prepare',str(self.base),'--public-preflight']), \
             mock.patch.object(inputs.socket,'getaddrinfo',return_value=self.addresses('1.1.1.1','8.8.8.8','1.1.1.1')), \
             mock.patch.object(inputs.os,'environ') as environment:
            environment.get.side_effect=AssertionError('Provider environment accessed')
            inputs.main()
            environment.get.assert_not_called()
        value=json.loads((self.base/'preflight-policy.json').read_bytes())
        self.assertEqual(value['destinations'][0]['addresses'],['1.1.1.1','8.8.8.8'])
        self.assertFalse((self.base/'limited-provider.key').exists())
        self.assertFalse((self.base/'private-inputs.json').exists())
        self.assertFalse((self.base.parent/'anv-real-codex-public').exists())

    def test_nonpublic_or_unbounded_policy_refuses_without_output(self):
        for values in [[],['127.0.0.1'],['169.254.169.254'],['10.0.0.1'],[f'1.1.1.{n}' for n in range(1,10)]]:
            with self.subTest(values=values), \
                 mock.patch.object(sys,'argv',['prepare',str(self.base),'--public-preflight']), \
                 mock.patch.object(inputs.socket,'getaddrinfo',return_value=self.addresses(*values)), \
                 self.assertRaises(AssertionError):
                inputs.main()
            self.assertFalse((self.base/'preflight-policy.json').exists())

    def test_existing_output_is_never_replaced(self):
        target=self.base/'preflight-policy.json'
        target.write_bytes(b'owned-existing-output')
        with mock.patch.object(sys,'argv',['prepare',str(self.base),'--public-preflight']), \
             mock.patch.object(inputs.socket,'getaddrinfo',return_value=self.addresses('1.1.1.1')), \
             self.assertRaises(FileExistsError):
            inputs.main()
        self.assertEqual(target.read_bytes(),b'owned-existing-output')

    def test_missing_test_account_stops_before_dns_and_key_creation(self):
        with mock.patch.object(sys,'argv',['prepare',str(self.base)]), \
             mock.patch.dict(inputs.os.environ,{'ANV_TEST_OPENAI_API_KEY':''}), \
             mock.patch.object(inputs.socket,'getaddrinfo',side_effect=AssertionError('DNS before missing-account refusal')), \
             self.assertRaises(SystemExit):
            inputs.main()
        report=json.loads((self.base.parent/'anv-real-codex-public/account-readiness.json').read_bytes())
        self.assertEqual(report['classification'],'BLOCKED_LIMITED_TEST_ACCOUNT_MISSING')
        self.assertFalse(report['real_agent_acceptance'])
        self.assertFalse((self.base/'limited-provider.key').exists())


if __name__=='__main__':
    unittest.main()
