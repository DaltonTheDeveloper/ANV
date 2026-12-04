"""Static/public bootstrap controls; never execute Codex/UI on this host."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import sys
import unittest
from unittest import mock

SOURCE=Path(__file__).resolve().parent.parent/'examples/online-agent/anv-codex-tui-bootstrap'
sys.path.insert(0,str(SOURCE.parent))
loader=importlib.machinery.SourceFileLoader('anv_tui_bootstrap_asset',str(SOURCE))
spec=importlib.util.spec_from_loader(loader.name,loader)
bootstrap=importlib.util.module_from_spec(spec);loader.exec_module(bootstrap)


class EmptyAuthBootstrapAssetTests(unittest.TestCase):
    def test_actual_bootstrap_launch_gets_closed_legacy_environment_and_owned_tty_only(self):
        with tempfile.TemporaryDirectory(prefix='anv-ui-launch-env-') as temporary:
            with mock.patch.dict(os.environ,{'CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT':'0','OPENAI_API_KEY':'synthetic-not-for-child'}):
                environment=bootstrap.fresh_environment(Path(temporary))
                sentinel=object()
                with mock.patch.object(bootstrap.subprocess,'Popen',return_value=sentinel) as launch:
                    self.assertIs(bootstrap.start_ui(19,environment),sentinel)
            args,options=launch.call_args
            self.assertEqual(args,(bootstrap.command(),))
            self.assertIs(options['env'],environment)
            self.assertEqual(options['env']['CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT'],'1')
            self.assertNotIn('OPENAI_API_KEY',options['env'])
            self.assertNotIn('synthetic-not-for-child',str(args)+str(options['env']))
            self.assertEqual([options[name] for name in ('stdin','stdout','stderr')],[19,19,19])
            self.assertTrue(options['close_fds']);self.assertIs(options['preexec_fn'],bootstrap.child_terminal)

    def test_sdk_raw_capture_is_empty_owned_single_link_and_no_follow(self):
        with tempfile.TemporaryDirectory(prefix='anv-sdk-private-capture-') as temporary:
            root=Path(temporary);path=root/'raw.bin';path.write_bytes(b'')
            with mock.patch.object(bootstrap,'SDK_CAPTURE',path):
                fd=bootstrap.private_sdk_capture()
                self.assertFalse(os.get_inheritable(fd));os.write(fd,b'private synthetic bytes');os.close(fd)
                with self.assertRaises(ValueError):bootstrap.private_sdk_capture()
            path.write_bytes(b'');os.link(path,root/'other-link')
            with mock.patch.object(bootstrap,'SDK_CAPTURE',path),self.assertRaises(ValueError):bootstrap.private_sdk_capture()
            self.assertEqual(path.read_bytes(),b'')
            (root/'symbolic').symlink_to(path)
            with mock.patch.object(bootstrap,'SDK_CAPTURE',root/'symbolic'),self.assertRaises(OSError):bootstrap.private_sdk_capture()

    def test_bootstrap_environment_is_fresh_empty_auth_and_never_inherits_host_key(self):
        with tempfile.TemporaryDirectory(prefix='anv-empty-auth-config-') as temporary:
            root=Path(temporary)
            with mock.patch.dict(os.environ,{'OPENAI_API_KEY':'synthetic-host-key-not-for-guest','CODEX_HOME':'/private/host-home','CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT':'0'}):
                environment=bootstrap.fresh_environment(root)
            self.assertNotIn('OPENAI_API_KEY',environment)
            self.assertEqual(environment['CODEX_TUI_DISABLE_KEYBOARD_ENHANCEMENT'],'1')
            self.assertNotIn('synthetic-host-key',str(environment))
            self.assertNotIn('/private/',str(environment))
            home=Path(environment['HOME']);codex=Path(environment['CODEX_HOME']);temp=Path(environment['TMPDIR'])
            for path in [home,codex,temp]:
                self.assertEqual(path.parent,root);self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o700)
            self.assertNotEqual(home,codex);self.assertNotIn(temp,home.parents)
            self.assertFalse((codex/'auth.json').exists())
            self.assertEqual(set(path.name for path in codex.iterdir()),{'config.toml'})
            with self.assertRaises(FileExistsError):bootstrap.fresh_environment(root)

    def test_fixed_interactive_command_has_no_auth_login_or_model_prompt(self):
        self.assertEqual(bootstrap.command(),['/usr/local/bin/codex','--strict-config','--no-daemon','--no-alt-screen',
                         '--sandbox','danger-full-access','--ask-for-approval','never','--cd','/work'])
        self.assertNotIn('login',bootstrap.command());self.assertNotIn('exec',bootstrap.command())
        self.assertEqual(bootstrap.READY,b'\nANV_CODEX_TUI_BOOTSTRAP_READY\n')
        self.assertEqual(bootstrap.DONE,b'\nANV_CODEX_TUI_BOOTSTRAP_DONE\n')


if __name__=='__main__':unittest.main()
