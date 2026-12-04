"""Guest-local Codex terminal compatibility; never query the owner's terminal.

The host output filter remains authoritative. Only the pinned UI's observed
startup requests get synthetic replies on its private guest PTY. All other
output still passes through the unchanged host filter. No terminal identity,
clipboard, theme, or host-generated reply is read or forwarded here.
"""
import codecs
import errno
import fcntl
import os
import pty
import selectors
import struct
import subprocess
import termios
import time
import tty
import unicodedata

BASELINE=b'\x1b[2J\x1b[H'
QUEUE_LIMIT=65536
STREAM_LIMIT=16<<20


class QueryAdapter:
    """Continuous bounded tokenizer; returned replies are guest-input ONLY.

    At the first cursor query, an ordered clear/home commands a virtual origin
    before the one startup cursor response. It does not observe or attest the
    physical owner's screen. This is a
    conservative virtual legacy terminal profile: Kitty and focus events are
    unavailable, and colors are fixed hints, not observations of the owner.
    """
    def __init__(self):
        self.decoder=codecs.getincrementaldecoder('utf-8')('strict')
        self.pending='';self.ended=False;self.failed=False
        self.cursor_answered=False;self.counts={};self.reply_bytes=0
        self.failure='none';self.previous='stream-start'

    def refuse(self,reason):
        if self.failure=='none':self.failure=reason
        self.failed=True
        raise ValueError('Guest terminal adapter refused')

    def record(self,name):
        count=self.counts.get(name,0)+1
        if count>16 or sum(self.counts.values())>=64:self.refuse('query-count-bound')
        self.counts[name]=count

    def token(self,value):
        if value=='\x1b[8$p':
            # Optional BiDi inspection is unsupported by this virtual profile.
            # Silence makes the SDK retain None; it asserts no physical owner
            # ordering state and never asks or reconfigures that terminal.
            self.record('bidi-mode-query-unsupported');self.previous='startup-query';return '', ''
        if value=='\x1b[?1007$p':
            # The pinned SDK always probes alternate scrolling at startup. It
            # is disabled in this virtual profile; never ask/change the owner.
            self.record('alternate-scroll-mode-query');self.previous='startup-query'
            return '', '\x1b[?1007;2$y'
        if value.startswith('\x1b[') and value.endswith('$p'):
            self.refuse('unsupported-terminal-mode-query')
        if value in ('\x1b[?1007h','\x1b[?1007l','\x1b[8h','\x1b[8l'):
            self.refuse('unsupported-terminal-mode-toggle')
        if value=='\x1b[6n':
            if self.cursor_answered:self.refuse('multiple-cursor-query')
            self.cursor_answered=True;self.record('cursor-position-dsr')
            self.previous='cursor-rebaseline'
            return BASELINE.decode('ascii'), '\x1b[1;1R'
        if value=='\x1b[?u':
            # No Kitty response: the following legacy DA terminates detection
            # without advertising an enhanced keyboard protocol we do not use.
            self.record('keyboard-protocol-query');self.previous='startup-query';return '', ''
        if value=='\x1b[c':
            self.record('primary-device-attributes');self.previous='startup-query';return '', '\x1b[?1;0c'
        if value in ('\x1b[?1004h','\x1b[?1004l'):
            self.record('focus-events-local-only');self.previous='focus-mode';return '', ''
        if value in ('\x1b[<u','\x1b[<1u'):
            # This virtual profile never pushes/advertises Kitty. The SDK's
            # two observed unconditional cleanup POPs are guest-local no-ops;
            # they must not pop an unrelated owner emulator keyboard stack.
            self.record('keyboard-cleanup-local-only');self.previous='keyboard-cleanup';return '', ''
        if value=='\x1b[=0u':
            # Explicit zero flags are idempotent in this non-Kitty virtual
            # profile. Do not change the owner emulator or input encoding.
            self.record('keyboard-zero-reset-local-only');self.previous='keyboard-reset';return '', ''
        if value=='\x1b[>4;0m':
            # Pinned SDK exit cleanup disables xterm ModifyOtherKeys even when
            # keyboard enhancement was disabled at startup. The virtual legacy
            # profile never enables it, so consume this exact reset locally.
            self.record('modify-other-keys-reset-local-only');self.previous='keyboard-reset';return '', ''
        if value.startswith('\x1b[>') and value.endswith('m'):
            self.refuse('unsupported-keyboard-other')
        if value.startswith('\x1b[') and value.endswith('u') and value!='\x1b[u':
            # No protocol pushes, alternate POP parameters, or unknown keyboard
            # controls become owner modes or silently acquire compatibility.
            category={'=':'set','>':'push','<':'pop'}.get(value[2:3],'other')
            self.refuse('unsupported-keyboard-'+category)
        if value.startswith('\x1b]'):
            if value.endswith('\x07'):body=value[2:-1]
            elif value.endswith('\x1b\\'):body=value[2:-2]
            else:self.refuse('osc-terminator')
            colors={'10;?':('foreground-color-query','10;rgb:dddd/dddd/dddd'),
                    '11;?':('background-color-query','11;rgb:0000/0000/0000')}
            if body not in colors:self.refuse('unknown-osc')
            name,reply=colors[body];self.record(name)
            self.previous='startup-query'
            return '', '\x1b]'+reply+'\x1b\\'
        # Forward complete non-query tokens only to the existing strict owner
        # filter. Unknown CSI/ESC modes remain refused there, never waived.
        self.previous='csi-output' if value.startswith('\x1b[') else 'esc-output'
        return value,''

    def feed(self,data):
        if self.ended or self.failed or not isinstance(data,bytes) or len(data)>QUEUE_LIMIT:
            self.refuse('stream-state' if self.ended or self.failed else 'input-bound')
        display=[];replies=[]
        try:
            for char in self.decoder.decode(data):
                if self.pending:
                    self.pending+=char
                    if len(self.pending)>128:self.refuse('escape-bound')
                    prefix=self.pending
                    complete=False
                    if prefix=='\x1b[' or prefix=='\x1b]' or prefix=='\x1b(':continue
                    if prefix.startswith('\x1b['):
                        if not ' '<=char<='~':self.refuse('csi-byte')
                        complete='@'<=char<='~'
                    elif prefix.startswith('\x1b]'):
                        if char=='\x07' or prefix.endswith('\x1b\\'):complete=True
                        elif char=='\x1b':continue
                        elif len(prefix)>2 and prefix[-2]=='\x1b':self.refuse('osc-escape')
                        elif not ' '<=char<='~':self.refuse('osc-byte')
                    elif prefix.startswith('\x1b('):complete=len(prefix)==3
                    else:
                        if char in 'PX^_':self.refuse('control-string')
                        complete=True
                    if complete:
                        visible,reply=self.token(prefix);display.append(visible);replies.append(reply);self.pending=''
                    continue
                if char=='\x1b':self.pending=char;continue
                if unicodedata.category(char)=='Cc' and char not in '\b\t\r\n':self.refuse('control-byte')
                display.append(char)
                self.previous='text' if char not in '\b\t\r\n' else 'control-whitespace'
            result=''.join(display).encode('utf-8');reply=''.join(replies).encode('ascii')
            self.reply_bytes+=len(reply)
            if self.reply_bytes>4096:self.refuse('reply-bound')
            return result,reply
        except (ValueError,UnicodeError):
            if self.failure=='none':self.failure='invalid-utf8'
            self.failed=True;raise

    def finish(self):
        if self.ended or self.failed:self.refuse('stream-state')
        self.ended=True
        try:
            if self.decoder.decode(b'',final=True) or self.pending:self.refuse('incomplete-output')
        except (ValueError,UnicodeError):
            if self.failure=='none':self.failure='invalid-utf8'
            self.failed=True;raise


def _child_terminal():
    os.setsid();fcntl.ioctl(0,termios.TIOCSCTTY,0)


def _geometry(fd):
    size=os.get_terminal_size(fd)
    if not 1<=size.lines<=4096 or not 1<=size.columns<=4096:raise ValueError('Guest geometry refused')
    return struct.pack('HHHH',size.lines,size.columns,0,0)


def run_terminal(argv,environment):
    """One actual SDK child, private PTY and bounded queues; no auth stdin.

    This relay has no host cleanup/result authority. The outer admitted guard
    still cancels, freezes and proves exact container/volume cleanup. Only the
    exact Popen child may be signalled/reaped here; no process-group/UID sweep.
    """
    if not all(os.isatty(fd) for fd in (0,1,2)):raise ValueError('Guest TTY required')
    master,slave=pty.openpty();child=None
    before=termios.tcgetattr(0)
    flags={fd:fcntl.fcntl(fd,fcntl.F_GETFL) for fd in (0,1)}
    adapter=QueryAdapter();outgoing=bytearray(BASELINE);incoming=bytearray()
    eof=False;input_eof=False;finished=False;exited=None;total_out=0;total_in=0
    try:
        geometry=_geometry(0);fcntl.ioctl(slave,termios.TIOCSWINSZ,geometry)
        tty.setraw(0,termios.TCSANOW)
        for fd in (0,1):fcntl.fcntl(fd,fcntl.F_SETFL,flags[fd]|os.O_NONBLOCK)
        os.set_blocking(master,False)
        child=subprocess.Popen(argv,stdin=slave,stdout=slave,stderr=slave,env=environment,
                               close_fds=True,preexec_fn=_child_terminal)
        os.close(slave);slave=-1
        with selectors.DefaultSelector() as watch:
            watch.register(master,selectors.EVENT_READ,'sdk');watch.register(0,selectors.EVENT_READ,'owner')
            while True:
                now=time.monotonic();status=child.poll()
                if status is not None and exited is None:exited=now
                if status is not None and eof and not outgoing:break
                if exited is not None and now-exited>3:raise TimeoutError('Guest SDK terminal EOF required')
                if input_eof and status is None:raise ValueError('Owner terminal input ended')
                current=_geometry(0)
                if current!=geometry:fcntl.ioctl(master,termios.TIOCSWINSZ,current);geometry=current
                for key,_ in watch.select(.025):
                    if key.data=='sdk':
                        try:data=os.read(master,8192)
                        except BlockingIOError:continue
                        except OSError as error:
                            if error.errno!=errno.EIO:raise
                            data=b''
                        if not data:
                            adapter.finish();finished=True;eof=True;watch.unregister(master);continue
                        total_out+=len(data)
                        if total_out>STREAM_LIMIT:raise ValueError('Guest SDK output bound')
                        visible,replies=adapter.feed(data);outgoing.extend(visible);incoming.extend(replies)
                    else:
                        try:data=os.read(0,8192)
                        except BlockingIOError:continue
                        if not data:input_eof=True;watch.unregister(0);continue
                        total_in+=len(data)
                        if total_in>STREAM_LIMIT:raise ValueError('Owner input bound')
                        incoming.extend(data)
                if len(outgoing)>QUEUE_LIMIT or len(incoming)>QUEUE_LIMIT:raise ValueError('Guest terminal queue bound')
                for fd,queue in ((1,outgoing),(master,incoming)):
                    if not queue:continue
                    try:count=os.write(fd,queue[:8192])
                    except BlockingIOError:continue
                    if count<=0:raise OSError('Guest terminal short write')
                    del queue[:count]
        if not finished:raise ValueError('Guest output EOF required')
        returncode=child.wait(timeout=2)
        return returncode if returncode>=0 else 128-returncode
    finally:
        # Even on parser/input/refusal paths, restore the admitted outer TTY.
        # Failed direct-child join remains an error; outer guard owns cleanup.
        failures=[]
        if child is not None and child.poll() is None:
            try:child.terminate();child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:child.kill();child.wait(timeout=2)
                except (OSError,subprocess.SubprocessError) as error:failures.append(error)
            except (OSError,subprocess.SubprocessError) as error:failures.append(error)
        for fd in (slave,master):
            if fd>=0:
                try:os.close(fd)
                except OSError as error:failures.append(error)
        try:
            termios.tcsetattr(0,termios.TCSANOW,before)
            if termios.tcgetattr(0)!=before:raise ValueError('Guest TTY restoration refused')
        except (OSError,ValueError) as error:failures.append(error)
        for fd,original in flags.items():
            try:
                fcntl.fcntl(fd,fcntl.F_SETFL,original)
                if fcntl.fcntl(fd,fcntl.F_GETFL)!=original:raise ValueError('Guest TTY flags restoration refused')
            except (OSError,ValueError) as error:failures.append(error)
        if failures:raise ValueError('Guest relay restoration or join refused')
