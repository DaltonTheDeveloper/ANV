"""Linux owner-PTY actuator for the explicit real interactive Codex acceptance.

This launches only a saved interactive ANV intent. It never opens referenced
provider credentials or executes returned application code. Terminal text can
only request up to two Ctrl-C input bytes. It grants no model/result/cleanup
success: the caller must validate the patch and run fresh immutable tests in a
new verified guard. Raw captures are private and must never be auto-uploaded.
"""
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import pty
import re
import secrets
import selectors
import stat
import struct
import subprocess
import sys
import termios
import time

from online_acceptance_platform import native_env,open_owned_file,reject_parent_aliases

LIMIT=1<<20
PLAN_LIMIT=65536
PREFIX='ANV_SYNTHETIC_DEVELOPER_ACCEPTANCE_V1\n'
KIND='anv-online-interactive-reviewed-work-1'
AUTHORITY=('guest_exit_status_verified','result_authority','cleanup_authority',
           'real_model_qualified','full_product_completion')
FLAGS=('controlling_tty_created','raw_mode_observed','child_waited','terminal_eof','stderr_eof',
       'termios_restored','stdio_flags_restored','owned_handles_closed',
       'completion_marker_observed','original_intent_current')
STAGES=frozenset(('none arguments ordinary-owner public-intent launch capture timeout terminal-state '
                  'complete-eof command-wait intent-current owned-close private-capture').split())


class InteractiveSessionError(ValueError):
    def __init__(self,facts):
        self.facts=dict(facts)
        super().__init__('Interactive owner session refused; private fixture retained')


def _new_session():
    os.setsid()
    fcntl.ioctl(0,termios.TIOCSCTTY,0)


def _read_intent(path,expected):
    fd=open_owned_file(path)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or
                before.st_uid!=os.geteuid() or not 1<=before.st_size<=PLAN_LIMIT):
            raise ValueError('Private bounded public intent required')
        data=bytearray()
        while len(data)<=PLAN_LIMIT:
            part=os.read(fd,min(8192,PLAN_LIMIT+1-len(data)))
            if not part:break
            data.extend(part)
        after=os.fstat(fd)
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
        if stamp(before)!=stamp(after) or len(data)!=before.st_size or hashlib.sha256(data).hexdigest()!=expected:
            raise ValueError('Public intent changed')
        def unique(rows):
            result={}
            for key,value in rows:
                if key in result:raise ValueError('Duplicate intent field')
                result[key]=value
            return result
        value=json.loads(data,object_pairs_hook=unique)
        if (not isinstance(value,dict) or set(value)!={'version','kind','args'} or type(value['version']) is not int or value['version']!=1 or
                value['kind']!=KIND or not isinstance(value['args'],list) or len(value['args'])!=14 or
                not all(isinstance(v,str) and v and '\x00' not in v for v in value['args'])):
            raise ValueError('Saved interactive intent required')
        a=value['args']
        if a[0]!='--remote-worker' or a[3]!='agent-work-pty' or a[6]!='project-work-changes-pty':
            raise ValueError('Interactive remote route required')
        for i in (1,4,7,8,11,13):
            if not Path(a[i]).is_absolute() or str(Path(a[i]))!=a[i]:raise ValueError('Canonical intent paths required')
        for i in (2,5,9,12):
            if not re.fullmatch('[0-9a-f]{64}',a[i]):raise ValueError('Intent digest refused')
        if not re.fullmatch('sha256:[0-9a-f]{64}',a[10]):raise ValueError('Immutable intent image required')
        canonical=json.dumps(value,separators=(',',':'),ensure_ascii=False)
        for literal,escape in [('&','\\u0026'),('<','\\u003c'),('>','\\u003e'),('\u2028','\\u2028'),('\u2029','\\u2029')]:
            canonical=canonical.replace(literal,escape)
        if bytes(data)!=canonical.encode():
            raise ValueError('Canonical saved intent required')
        return bytes(data),stamp(after)
    finally:os.close(fd)


def _capture_failure(output,streams):
    for channel,data in streams.items():
        fd=open_owned_file(output/('private-interactive-refused.'+channel),write=True,exclusive=True)
        try:
            view=memoryview(data)
            while view:
                n=os.write(fd,view)
                if n<=0:raise OSError('Private capture short write')
                view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)


class InteractiveCodexAcceptance:
    profile_command='agent-profile-pty'
    agent_command='agent-work-pty'
    change_command='project-work-changes-pty'
    plan_kind=KIND

    def __init__(self,output,base_task):
        self.output=Path(output)
        self._used=False
        if (not isinstance(base_task,str) or not base_task.startswith(PREFIX) or
                '\x00' in base_task or not 1<=len(base_task.encode())<=10000):
            raise ValueError('Fixed synthetic acceptance task required')
        nonce=secrets.token_hex(12)
        head='ANV_INTERACTIVE_DONE_'
        self.marker=(head+nonce).encode('ascii')
        # The complete trigger is absent from the prompt's literal bytes, so
        # ordinary prompt rendering cannot directly satisfy this actuator.
        self.task=(base_task+' After the repair and tests, finish with one line containing the exact '
                   'concatenation of "'+head+'" and "'+nonce+'". Do not emit that concatenation '
                   'before completing the task. Then wait for the owner exit input.')
        if self.marker in self.task.encode() or len(self.task.encode())>12000:raise ValueError('Task trigger refused')
        self.last_session={'kind':'anv-owner-interactive-session-1','outcome':'not-started','failure_stage':'none',
                           **dict.fromkeys(FLAGS,False),**dict.fromkeys(AUTHORITY,False),
                           'exit_controls_sent':0,'terminal_bytes':0,'stderr_bytes':0,'command_exit_code':None}

    def run(self,argv,env,timeout):
        facts=self.last_session
        stage='arguments';proc=None;master=slave=observer=None;selector=None
        streams={'stdout':bytearray(),'stderr':bytearray()}
        terminal_open=stderr_open=False;original=None;original_flags=None;intent=None
        exited=None;first_control=None;marker_tail=b'';failed=None;private_ready=False
        try:
            if self._used:raise ValueError('Interactive actuator is single-use')
            self._used=True
            a=list(map(str,argv))
            if (len(a)!=4 or a[1]!='work-run' or not Path(a[0]).is_absolute() or
                    str(Path(a[0]))!=a[0] or not Path(a[2]).is_absolute() or str(Path(a[2]))!=a[2] or
                    not re.fullmatch('[0-9a-f]{64}',a[3]) or type(timeout) not in (int,float) or
                    not math.isfinite(timeout) or not .05<=timeout<=1200):
                raise ValueError('Exact bounded saved interactive command required')
            stage='ordinary-owner'
            if sys.platform!='linux' or os.getuid()==0 or os.getuid()!=os.geteuid() or os.getgid()!=os.getegid():
                raise ValueError('Ordinary native Linux owner required')
            reject_parent_aliases(self.output)
            info=self.output.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                raise ValueError('Existing private owner output required')
            private_ready=True
            closed=native_env(self.output,{})
            if not isinstance(env,dict) or set(env)-set(closed)-{'ANV_PROJECT_TOKEN','ANV_HOST_CANARY'}:
                raise ValueError('Closed synthetic host environment required')
            for name,value in closed.items():
                if env.get(name)!=value:raise ValueError('Native host environment changed')
            for name,kind in [('ANV_PROJECT_TOKEN','project'),('ANV_HOST_CANARY','host')]:
                if name in env:
                    if not isinstance(env[name],str) or not re.fullmatch('anv-synthetic-'+kind+'-[0-9a-f]{32}',env[name]):
                        raise ValueError('Synthetic boundary canary required')
                    closed[name]=env[name]
            stage='public-intent';intent=_read_intent(Path(a[2]),a[3])
            master,slave=pty.openpty();observer=os.dup(slave)
            for fd in (master,slave,observer):
                if os.get_inheritable(fd):raise ValueError('Noninheritable owner PTY descriptors required')
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
            original=termios.tcgetattr(observer);original_flags=fcntl.fcntl(observer,fcntl.F_GETFL)
            os.set_blocking(master,False)
            stage='launch'
            proc=subprocess.Popen(a,stdin=slave,stdout=slave,stderr=subprocess.PIPE,env=closed,
                                  close_fds=True,preexec_fn=_new_session)
            facts['controlling_tty_created']=True
            os.close(slave);slave=None
            os.set_blocking(proc.stderr.fileno(),False)
            selector=selectors.DefaultSelector();selector.register(master,selectors.EVENT_READ,'stdout')
            selector.register(proc.stderr,selectors.EVENT_READ,'stderr')
            terminal_open=stderr_open=True
            deadline=time.monotonic()+timeout
            while terminal_open or stderr_open or proc.poll() is None:
                now=time.monotonic()
                stage='timeout'
                if now>=deadline:raise TimeoutError('Interactive command deadline')
                status=proc.poll()
                if status is not None:
                    facts['child_waited']=True;facts['command_exit_code']=status
                    if exited is None:
                        exited=now
                        attrs=termios.tcgetattr(observer)
                        facts['termios_restored']=attrs==original
                        facts['stdio_flags_restored']=fcntl.fcntl(observer,fcntl.F_GETFL)==original_flags
                        os.close(observer);observer=None
                    stage='complete-eof'
                    if now-exited>3:raise TimeoutError('Owned terminal and stderr EOF required')
                else:
                    attrs=termios.tcgetattr(observer)
                    raw=attrs[3]&(termios.ICANON|termios.ECHO|termios.ISIG)==0 and attrs!=original
                    facts['raw_mode_observed']|=raw
                    if facts['completion_marker_observed'] and raw and facts['exit_controls_sent']<2:
                        if first_control is None or now-first_control>=.35:
                            stage='terminal-state'
                            if os.write(master,b'\x03')!=1:raise OSError('Bounded exit input refused')
                            facts['exit_controls_sent']+=1
                            if first_control is None:first_control=now
                stage='capture'
                for key,_ in selector.select(min(.025,max(0,deadline-time.monotonic()))):
                    name=key.data
                    try:data=os.read(key.fd,8192)
                    except BlockingIOError:continue
                    except OSError as error:
                        if name!='stdout' or error.errno!=errno.EIO:raise
                        data=b''
                    if not data:
                        selector.unregister(key.fileobj)
                        if name=='stdout':terminal_open=False;facts['terminal_eof']=True
                        else:stderr_open=False;facts['stderr_eof']=True
                        continue
                    remaining=LIMIT-sum(map(len,streams.values()))
                    streams[name].extend(data[:remaining])
                    facts['terminal_bytes']=len(streams['stdout']);facts['stderr_bytes']=len(streams['stderr'])
                    if len(data)>remaining:raise ValueError('Private interactive capture bound')
                    if name=='stdout':
                        check=marker_tail+data
                        # This untrusted occurrence is ONLY an exit-input trigger,
                        # never semantic model/test/result/cleanup evidence.
                        facts['completion_marker_observed']|=self.marker in check
                        marker_tail=check[-len(self.marker)+1:]
            stage='command-wait'
            facts['command_exit_code']=proc.wait(timeout=max(.01,deadline-time.monotonic()))
            facts['child_waited']=True
            stage='terminal-state'
            if (not facts['raw_mode_observed'] or not facts['termios_restored'] or not facts['stdio_flags_restored'] or
                    not facts['completion_marker_observed'] or not 1<=facts['exit_controls_sent']<=2):
                raise ValueError('Interactive raw/input/restoration control not observed')
            stage='intent-current';facts['original_intent_current']=_read_intent(Path(a[2]),a[3])==intent
            if not facts['original_intent_current']:raise ValueError('Saved interactive intent changed')
        except (OSError,ValueError,TypeError,RecursionError,OverflowError,subprocess.SubprocessError) as error:
            failed=error;facts['failure_stage']=stage
        finally:
            if failed is None and sys.exc_info()[1] is not None:
                failed=sys.exc_info()[1];facts['failure_stage']=stage
            # Sole waiter/signaller for the exact Popen child, never a process
            # group, UID sweep or unrelated/adopted descendant reaper.
            if proc is not None and proc.poll() is None:
                try:proc.terminate();proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:proc.kill();proc.wait(timeout=3)
                    except (OSError,subprocess.SubprocessError) as error:failed=failed or error
                except (OSError,subprocess.SubprocessError) as error:failed=failed or error
            if proc is not None and proc.poll() is not None:
                facts['child_waited']=True;facts['command_exit_code']=proc.returncode
            errors=[]
            for operation in [*([selector.close] if selector is not None else []),
                              *([proc.stderr.close] if proc is not None and proc.stderr is not None else []),
                              *[lambda fd=fd:os.close(fd) for fd in (observer,slave,master) if fd is not None]]:
                try:operation()
                except OSError as error:errors.append(error)
            facts['owned_handles_closed']=not errors
            if errors:
                failed=failed or errors[0];facts['failure_stage']='owned-close'
            if failed is None:
                facts['outcome']='joined-restored';facts['failure_stage']='none'
            else:
                facts['outcome']='refused'
                if private_ready:
                    try:_capture_failure(self.output,{name:bytes(raw) for name,raw in streams.items()})
                    except (OSError,ValueError):facts['failure_stage']='private-capture'
        if failed is not None:raise InteractiveSessionError(facts) from None
        return facts['command_exit_code'],{name:bytes(raw) for name,raw in streams.items()}
