"""Synthetic query/owned-PTY controls; never execute Codex or a provider call."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import selectors
import struct
import subprocess
import sys
import termios
import time
import unittest

SOURCE=Path(__file__).resolve().parent.parent/'examples/online-agent'
sys.path.insert(0,str(SOURCE))
from anv_codex_terminal import BASELINE,QueryAdapter


class GuestTerminalAdapterTests(unittest.TestCase):
    def test_exact_startup_queries_all_chunk_splits_are_guest_local(self):
        queries=[(b'\x1b[8$p',b''),(b'\x1b[?1007$p',b'\x1b[?1007;2$y'),(b'\x1b[6n',b'\x1b[1;1R'),(b'\x1b[?u',b''),(b'\x1b[c',b'\x1b[?1;0c'),
                 (b'\x1b]10;?\x07',b'\x1b]10;rgb:dddd/dddd/dddd\x1b\\'),
                 (b'\x1b]11;?\x1b\\',b'\x1b]11;rgb:0000/0000/0000\x1b\\'),
                 (b'\x1b[?1004h',b''),(b'\x1b[?1004l',b''),
                 (b'\x1b[<u',b''),(b'\x1b[<1u',b''),(b'\x1b[=0u',b''),(b'\x1b[>4;0m',b'')]
        for query,expected in queries:
            for split in range(len(query)+1):
                adapter=QueryAdapter();visible=b'';reply=b''
                for part in (query[:split],query[split:]):
                    output,answer=adapter.feed(part);visible+=output;reply+=answer
                adapter.finish();self.assertEqual(visible,BASELINE if query==b'\x1b[6n' else b'');self.assertEqual(reply,expected)
                self.assertEqual(sum(adapter.counts.values()),1)
        adapter=QueryAdapter();visible,reply=adapter.feed(b'\x1b[?u\x1b[c')
        self.assertEqual(visible,b'');self.assertEqual(reply,b'\x1b[?1;0c')
        self.assertNotIn(b'u',reply,'Do not advertise Kitty enhanced input support')

    def test_unsafe_controls_and_incomplete_utf8_never_become_owner_output(self):
        for bad in [b'\x1b]52;c;?\x07',b'\x1b]52;c;YWJj\x1b\\',b'\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\',
                    b'\x1b^payload\x1b\\',b'\x1b]12;?\x07',b'\x9b6n','\u009b6n'.encode()]:
            for split in range(len(bad)+1):
                adapter=QueryAdapter();seen=b''
                with self.assertRaises((ValueError,UnicodeError)):
                    for part in (bad[:split],bad[split:]):
                        output,_=adapter.feed(part);seen+=output
                    adapter.finish()
                self.assertEqual(seen,b'')
                with self.assertRaises(ValueError):adapter.feed(b'fallback refused')
        for bad in [b'\x1b[',b'\xf0\x9f',b'\x1b]10;?\x1b']:
            adapter=QueryAdapter();self.assertEqual(adapter.feed(bad),(b'',b''))
            with self.assertRaises((ValueError,UnicodeError)):adapter.finish()
        # A different query is preserved for refusal by the unchanged owner
        # filter, never consumed or answered under this narrow compatibility.
        adapter=QueryAdapter();self.assertEqual(adapter.feed(b'\x1b[18t'),(b'\x1b[18t',b''))

    def test_first_cursor_query_commands_origin_after_visible_output_but_second_refuses(self):
        for prefix in [b'visible',b'\n',b'\x1b[3C']:
            adapter=QueryAdapter();self.assertEqual(adapter.feed(prefix),(prefix,b''))
            self.assertEqual(adapter.feed(b'\x1b[6n'),(BASELINE,b'\x1b[1;1R'))
            self.assertEqual(adapter.previous,'cursor-rebaseline')
        adapter=QueryAdapter();adapter.feed(b'\x1b[6n')
        with self.assertRaises(ValueError):adapter.feed(b'\x1b[6n')
        self.assertEqual(adapter.failure,'multiple-cursor-query')
        self.assertEqual(adapter.previous,'cursor-rebaseline')
        adapter=QueryAdapter()
        with self.assertRaises(ValueError):adapter.feed(b'\x1b[c'*17)
        self.assertEqual(adapter.failure,'query-count-bound')
        adapter=QueryAdapter()
        with self.assertRaises(ValueError):adapter.feed(b'\x1b['+b'0'*128)
        self.assertEqual(adapter.failure,'escape-bound')
        # Valid Unicode whose continuation byte is 0x9b remains printable;
        # the production POSIX session enrolls UTF-8 before displaying it.
        value='\u061b'.encode();adapter=QueryAdapter()
        self.assertEqual(adapter.feed(value[:1]),(b'',b''))
        self.assertEqual(adapter.feed(value[1:]),(value,b''));adapter.finish()

    def test_refusal_and_previous_token_facts_are_closed_and_sticky(self):
        adapter=QueryAdapter();adapter.feed(b'known synthetic prefix')
        with self.assertRaises(ValueError):adapter.feed(b'\x1b]52;c;PRIVATE_PAYLOAD\x07')
        self.assertEqual((adapter.failure,adapter.previous),('unknown-osc','text'))
        with self.assertRaises(ValueError):adapter.feed(b'no fallback')
        self.assertEqual((adapter.failure,adapter.previous),('unknown-osc','text'))

    def test_keyboard_pushes_and_other_pop_parameters_refuse_at_all_splits(self):
        for bad in [b'\x1b[>0u',b'\x1b[>1u',b'\x1b[>3u',b'\x1b[>7u',b'\x1b[>31u',
                    b'\x1b[<0u',b'\x1b[<2u',b'\x1b[<99u',b'\x1b[?2u',b'\x1b[0u',
                    b'\x1b[=1u',b'\x1b[=31u',b'\x1b[=00u',b'\x1b[=0;1u',b'\x1b[=0:0u']:
            for split in range(len(bad)+1):
                adapter=QueryAdapter();visible=b'';replies=b''
                with self.assertRaises(ValueError):
                    for part in (bad[:split],bad[split:]):
                        output,reply=adapter.feed(part);visible+=output;replies+=reply
                self.assertEqual((visible,replies),(b'',b''))
                category={b'=':'set',b'>':'push',b'<':'pop'}.get(bad[2:3],'other')
                self.assertEqual(adapter.failure,'unsupported-keyboard-'+category)
        # Ordinary cursor restoration is unchanged and still goes through the
        # authoritative host filter; it is not a Kitty cleanup POP.
        self.assertEqual(QueryAdapter().feed(b'\x1b[u'),(b'\x1b[u',b''))

    def test_nonzero_or_malformed_modify_other_keys_refuses_at_all_splits(self):
        for bad in [b'\x1b[>4;1m',b'\x1b[>4;2m',b'\x1b[>4;00m',b'\x1b[>4m',
                    b'\x1b[>4;0;1m',b'\x1b[>4;0:m']:
            for split in range(len(bad)+1):
                adapter=QueryAdapter();visible=b'';replies=b''
                with self.assertRaises(ValueError):
                    for part in (bad[:split],bad[split:]):
                        output,reply=adapter.feed(part);visible+=output;replies+=reply
                self.assertEqual((visible,replies),(b'',b''))
                self.assertEqual(adapter.failure,'unsupported-keyboard-other')

    def test_mode_query_variants_and_alternate_scroll_toggles_refuse_at_all_splits(self):
        for bad in [b'\x1b[?01007$p',b'\x1b[?1007;1$p',b'\x1b[?1007;25$p',b'\x1b[1007$p',b'\x1b[?25$p',
                    b'\x1b[08$p',b'\x1b[?8$p',b'\x1b[8;1$p',b'\x1b[8;1007$p',
                    b'\x1b[?1007h',b'\x1b[?1007l',b'\x1b[8h',b'\x1b[8l']:
            for split in range(len(bad)+1):
                adapter=QueryAdapter();visible=b'';replies=b''
                with self.assertRaises(ValueError):
                    for part in (bad[:split],bad[split:]):
                        output,reply=adapter.feed(part);visible+=output;replies+=reply
                self.assertEqual((visible,replies),(b'',b''))

    @unittest.skipUnless(sys.platform.startswith('linux'),'Image relay Linux PTY control')
    def test_actual_authored_child_gets_private_replies_resize_and_checked_eof(self):
        # This is authored synthetic code, never the actual SDK or model code.
        synthetic=r'''import os,termios,time,tty
assert all(os.isatty(fd) for fd in (0,1,2))
tty.setraw(0)
os.write(1,b'\x1b[=0uVISIBLE_BEFORE_QUERY')
queries=b'\x1b[8$p\x1b[?1007$p\x1b[6n\x1b[?u\x1b[c\x1b]10;?\x07\x1b]11;?\x1b\\\x1b[?1004h'
answer=b'\x1b[?1007;2$y\x1b[1;1R\x1b[?1;0c\x1b]10;rgb:dddd/dddd/dddd\x1b\\\x1b]11;rgb:0000/0000/0000\x1b\\'
os.write(1,queries)
received=b''
while len(received)<len(answer):received+=os.read(0,len(answer)-len(received))
assert received==answer
os.write(1,b'SYNTHETIC_PRIVATE_REPLIES_OK\n')
assert os.read(0,1)==b'x'
deadline=time.monotonic()+2
while os.get_terminal_size(0)!=(100,40):
    assert time.monotonic()<deadline
    time.sleep(.025)
os.write(1,b'SYNTHETIC_RESIZE_OK\n\x1b[<1u\x1b[<u\x1b[>4;0m')
'''
        runner='import sys;sys.path.insert(0,sys.argv[1]);from anv_codex_terminal import run_terminal;raise SystemExit(run_terminal([sys.executable,"-I","-c",sys.argv[2]],{"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}))'
        master,slave=pty.openpty();child=None
        original=termios.tcgetattr(slave)
        try:
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0));os.set_blocking(master,False)
            child=subprocess.Popen([sys.executable,'-I','-c',runner,str(SOURCE),synthetic],stdin=slave,stdout=slave,stderr=slave,
                                   close_fds=True,start_new_session=True,env={'PATH':os.defpath,'LANG':'C.UTF-8'})
            result=bytearray();sent=False;deadline=time.monotonic()+7
            with selectors.DefaultSelector() as watch:
                watch.register(master,selectors.EVENT_READ)
                while child.poll() is None or b'SYNTHETIC_RESIZE_OK' not in result:
                    self.assertLess(time.monotonic(),deadline,'Exact authored child/relay join bound')
                    for _ in watch.select(.025):
                        try:data=os.read(master,8192)
                        except BlockingIOError:continue
                        except OSError as error:
                            if error.errno==errno.EIO:continue
                            raise
                        result.extend(data);self.assertLessEqual(len(result),8192)
                    if not sent and b'SYNTHETIC_PRIVATE_REPLIES_OK' in result:
                        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',40,100,0,0))
                        self.assertEqual(os.write(master,b'x'),1);sent=True
            self.assertEqual(child.wait(timeout=2),0)
            self.assertTrue(bytes(result).startswith(BASELINE))
            self.assertIn(b'VISIBLE_BEFORE_QUERY'+BASELINE,result)
            for forbidden in [b'\x1b[6n',b'\x1b]10;',b'\x1b[?1004h',b'\x1b[1;1R',b'\x1b[<u',b'\x1b[<1u',b'\x1b[=0u',b'\x1b[>4;0m',b'\x1b[?1007$p',b'\x1b[?1007;2$y',b'\x1b[8$p']:
                self.assertNotIn(forbidden,result)
            self.assertEqual(termios.tcgetattr(slave),original)
        finally:
            if child is not None and child.poll() is None:child.kill();child.wait(timeout=2)
            os.close(master);os.close(slave)


if __name__=='__main__':unittest.main()
