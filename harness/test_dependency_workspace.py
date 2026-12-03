"""Local process/evidence fault controls; never native sandbox acceptance."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import subprocess
from unittest.mock import patch

from dependency_workspace import LIMIT, PUBLIC_FILES, bounded_run, publish_report, read_public_project


class DependencyControls(unittest.TestCase):
    def test_actual_finite_dual_eof_limit_deadline(self):
        code,streams=bounded_run([sys.executable,'-c',
            "import os;os.write(1,b'public out');os.write(2,b'public err')"],timeout=5)
        self.assertEqual((code,streams),(0,{'stdout':b'public out','stderr':b'public err'}))
        with self.assertRaisesRegex(AssertionError,'output bound'):
            bounded_run([sys.executable,'-c',f"import os;os.write(1,b'x'*{LIMIT+8192})"],timeout=5)
        with self.assertRaisesRegex(AssertionError,'deadline'):
            bounded_run([sys.executable,'-c','import time;time.sleep(3)'],timeout=.05)

    def test_publication_and_owned_object_refusals(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);report={'qualification_pass':True}
            (root/'signed-install.stdout').write_bytes(b'public')
            publish_report(root,report,os.geteuid(),os.getegid())
            self.assertTrue(json.loads((root/'dependency.json').read_bytes())['qualification_pass'])
        for mode in ['unexpected','link','hardlink','directory']:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);file=root/'signed-install.stdout'
                if mode=='unexpected':(root/'unknown').write_bytes(b'public')
                elif mode=='link':file.symlink_to('/dev/null')
                elif mode=='directory':file.mkdir()
                else:
                    original=root/'legacy-install.stdout';original.write_bytes(b'public');os.link(original,file)
                report={'qualification_pass':True}
                with self.assertRaises((AssertionError,OSError)):publish_report(root,report,os.geteuid(),os.getegid())
                self.assertFalse(report['qualification_pass'])

    def test_stream_close_fault_still_joins_exact_owned_child(self):
        real_popen=subprocess.Popen;children=[]
        class CloseFault:
            def __init__(self,stream):self.stream=stream
            def fileno(self):return self.stream.fileno()
            def close(self):
                self.stream.close();raise OSError('synthetic stream close fault')
        def spawn(*args,**kwargs):
            child=real_popen(*args,**kwargs);children.append(child)
            child.stdout=CloseFault(child.stdout);return child
        with patch('dependency_workspace.subprocess.Popen',side_effect=spawn):
            with self.assertRaisesRegex(AssertionError,'deadline'):
                bounded_run([sys.executable,'-c','import time;time.sleep(3)'],timeout=.05)
        self.assertEqual(len(children),1)
        self.assertIsNotNone(children[0].poll())
        self.assertTrue(children[0].stderr.closed)

    def test_selector_setup_fault_still_joins_exact_owned_child(self):
        real_popen=subprocess.Popen;children=[]
        def spawn(*args,**kwargs):
            child=real_popen(*args,**kwargs);children.append(child);return child
        with patch('dependency_workspace.subprocess.Popen',side_effect=spawn), \
             patch('dependency_workspace.selectors.DefaultSelector',side_effect=OSError('synthetic setup fault')):
            with self.assertRaisesRegex(OSError,'setup fault'):
                bounded_run([sys.executable,'-c','import time;time.sleep(3)'],timeout=5)
        self.assertEqual(len(children),1)
        self.assertIsNotNone(children[0].poll())
        self.assertTrue(children[0].stdout.closed and children[0].stderr.closed)

    def test_unknown_links_and_final_deadline_refuse_before_reads_or_success(self):
        for mode in ['positive','unknown','symlink','hardlink']:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temp:
                root=Path(temp)
                for name in PUBLIC_FILES:
                    file=root/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(b'public\n')
                if mode=='positive':
                    self.assertEqual(read_public_project(root),dict.fromkeys(PUBLIC_FILES,b'public\n'));continue
                if mode=='unknown':(root/'.env').write_bytes(b'synthetic excluded original\n')
                else:
                    file=root/'main.cjs';file.unlink()
                    if mode=='symlink':file.symlink_to(root/'package.json')
                    else:os.link(root/'package.json',file)
                with patch('dependency_workspace.os.open',side_effect=AssertionError('no byte reads allowed')) as opening:
                    with self.assertRaises(AssertionError):read_public_project(root)
                    opening.assert_not_called()
        # Empty stdout/stderr are not proof the still-live child completed.
        with self.assertRaises((AssertionError,subprocess.TimeoutExpired)):
            bounded_run([sys.executable,'-c','import os,time;os.close(1);os.close(2);time.sleep(2)'],timeout=.05)

    def test_write_or_directory_sync_failure_withholds_success(self):
        for mode in ['write','sync','close']:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);report={'qualification_pass':True};real_sync=os.fsync;real_write=os.write;real_close=os.close;calls=0
                def sync(fd):
                    nonlocal calls
                    calls+=1
                    if calls==2:raise OSError('synthetic directory sync fault')
                    return real_sync(fd)
                def write(fd,data):
                    nonlocal calls
                    calls+=1
                    if calls==1:raise OSError('synthetic first write fault')
                    return real_write(fd,data)
                def close(fd):
                    nonlocal calls
                    calls+=1;real_close(fd)
                    if calls==1:raise OSError('synthetic first close fault')
                method,effect={'write':('write',write),'sync':('fsync',sync),'close':('close',close)}[mode]
                with patch('dependency_workspace.os.'+method,side_effect=effect):
                    with self.assertRaises(OSError):publish_report(root,report,os.geteuid(),os.getegid())
                saved=json.loads((root/'dependency.json').read_bytes())
                self.assertFalse(saved['qualification_pass']);self.assertFalse(saved['evidence_publication_verified'])
