"""Fresh loopback OpenSSH transport for the existing guarded worker acceptance.

Run only as the explicit Linux fixture administrator. No provider credential or
owner private transport key is accepted. This deploys SSH, not a VM/no-share
backend. Unknown process/account state retains resources and withholds success.
"""
import base64
import ctypes
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import time

from online_acceptance_platform import bounded_native_run

WORKER_COMMAND='/usr/local/libexec/anv remote-worker /etc/anv/remote-worker.json'
CONFIG='/etc/anv/remote-worker.json'


def validate_ready_receipt(raw,profile_sha,image,policy_sha):
    true_fields=['same_connection_capability_reached','run_agent_refused','caller_context_alive','local_binding_current']
    false_fields=['provider_auth_supplied','public_request_sent','agent_executed','result_authority','cleanup_authority','full_product_completion']
    fields={'kind','marker','classification','profile_sha256','policy_sha256','image','connection_nonce',
            'auth_callback_count',*true_fields,*false_fields}
    if not isinstance(raw,bytes) or len(raw)>8192:raise ValueError('Bounded ready receipt required')
    value=json.loads(raw)
    if (not isinstance(value,dict) or set(value)!=fields or
            json.dumps(value,separators=(',',':')).encode()+b'\n'!=raw or
            value['kind']!='anv-agent-ready-probe-1' or value['marker']!='ANV_OPENSSH_CAPABILITY_REACHED_ONLY' or
            value['classification']!='PINNED_SSH_SAME_CONNECTION_CAPABILITY_REACHED_ONLY' or
            value['profile_sha256']!=profile_sha or value['image']!=image or value['policy_sha256']!=policy_sha or
            not isinstance(value['connection_nonce'],str) or not re.fullmatch('[0-9a-f]{32}',value['connection_nonce']) or
            type(value['auth_callback_count']) is not int or value['auth_callback_count']!=1 or
            any(value[name] is not True for name in true_fields) or any(value[name] is not False for name in false_fields)):
        raise ValueError('Exact source-free ready receipt required')
    return value


def canonical_public_key(raw):
    fields=raw.split()
    if len(fields)!=2 or fields[0]!=b'ssh-ed25519':
        raise ValueError('Dedicated Ed25519 public key required')
    wire=base64.b64decode(fields[1],validate=True)
    if (base64.b64encode(wire)!=fields[1] or len(wire)!=51 or
            wire[:19]!=b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'):
        raise ValueError('Canonical Ed25519 public wire key required')
    return b'ssh-ed25519 '+fields[1]


def read_regular(path,limit=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        if (not stat.S_ISREG(first.st_mode) or first.st_nlink!=1 or
                not 0<=first.st_size<=limit):
            raise ValueError('Bounded single-link fixture file required')
        raw=bytearray()
        while len(raw)<=limit:
            chunk=os.read(fd,min(65536,limit+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
        last=os.fstat(fd)
        identity=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,
                               value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if identity(first)!=identity(last) or len(raw)!=first.st_size:
            raise ValueError('Fixture file changed during read')
        return bytes(raw),identity(last)
    finally:os.close(fd)


def create(path,raw,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        remaining=memoryview(raw)
        while remaining:
            count=os.write(fd,remaining)
            if count<=0:raise OSError('Fixture short write')
            remaining=remaining[count:]
        os.fchmod(fd,mode);os.fsync(fd)
    finally:os.close(fd)
    return read_regular(path,max(len(raw),1))[1]


def protected_directory(path,mode=None):
    info=path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or
            info.st_uid!=0 or info.st_mode&0o022 or
            (mode is not None and stat.S_IMODE(info.st_mode)!=mode)):
        raise ValueError('Protected root fixture directory required')
    for parent in path.parents:
        part=parent.lstat()
        if not stat.S_ISDIR(part.st_mode) or stat.S_ISLNK(part.st_mode) or part.st_uid!=0 or part.st_mode&0o022:
            raise ValueError('Protected real fixture parents required')


def service_name(value):
    if not re.fullmatch(r'anvssh[0-9a-f]{16}',value):
        raise ValueError('Fresh fixture service name required')
    return value


def force_command(binary,sudo):
    if not re.fullmatch(r'/var/lib/anv-online-worker-[A-Za-z0-9_-]+/anv',str(binary)):
        raise ValueError('Fixed protected fixture worker path required')
    if str(sudo)!='/usr/bin/sudo':raise ValueError('Fixed sudo path required')
    return ('#!/bin/sh\nset -eu\n'
            '[ "${SSH_ORIGINAL_COMMAND-}" = '+shlex.quote(WORKER_COMMAND)+' ] || exit 126\n'
            'exec /usr/bin/sudo -n -- '+shlex.quote(str(binary))+' remote-worker '+CONFIG+'\n').encode()


def sudoers_text(user,binary):
    service_name(user)
    force_command(binary,'/usr/bin/sudo')
    return (f'Defaults:{user} !requiretty\n'
            f'{user} ALL=(root) NOPASSWD: {binary} remote-worker {CONFIG}\n').encode()


def sshd_configuration(user,port,host_key,pid_file,authorized_keys,forced_command):
    service_name(user)
    if type(port) is not int or not 1024<=port<=65535:raise ValueError('Loopback fixture port required')
    paths=[host_key,pid_file,authorized_keys,forced_command]
    if any(not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(path)) or '..' in Path(path).parts for path in paths):
        raise ValueError('Plain protected daemon paths required')
    return ('\n'.join([
        'AddressFamily inet',f'Port {port}','ListenAddress 127.0.0.1',
        f'HostKey {host_key}',f'PidFile {pid_file}',f'AuthorizedKeysFile {authorized_keys}',
        f'AllowUsers {user}','StrictModes yes','PermitRootLogin no',
        'AuthenticationMethods publickey','PubkeyAuthentication yes',
        'PasswordAuthentication no','KbdInteractiveAuthentication no','PermitEmptyPasswords no',
        'UsePAM yes','PermitUserEnvironment no','PermitUserRC no',
        'DisableForwarding yes','AllowTcpForwarding no','AllowStreamLocalForwarding no',
        'AllowAgentForwarding no','X11Forwarding no','PermitTunnel no','GatewayPorts no',
        'PermitTTY no','PermitOpen none','UseDNS no','PrintMotd no','PrintLastLog no','Banner none',
        'MaxAuthTries 2','MaxSessions 1','MaxStartups 2:100:2','LoginGraceTime 15',
        'HostKeyAlgorithms ssh-ed25519','PubkeyAcceptedAlgorithms ssh-ed25519',
        'LogLevel ERROR',f'ForceCommand {forced_command}','']) ).encode()


def children(pid):
    raw=Path(f'/proc/{pid}/task/{pid}/children').read_bytes()
    fields=raw.split()
    if len(raw)>65536 or len(fields)>1024 or any(not value.isdigit() for value in fields):
        raise ValueError('Bounded process child observation required')
    return {int(value) for value in fields}


def account_has_process(uid):
    count=0
    for row in os.scandir('/proc'):
        if not row.name.isdigit():continue
        count+=1
        if count>65536:raise ValueError('Process observation bound')
        try:
            with open(row.path+'/status','rb') as stream:raw=stream.read(65537)
        except FileNotFoundError:continue
        if len(raw)>65536:raise ValueError('Process status observation bound')
        matches=re.findall(rb'^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)$',raw,re.MULTILINE)
        if len(matches)!=1:raise ValueError('Process UID observation refused')
        if uid in map(int,matches[0]):return True
    return False


class OpenSSHWorker:
    def __init__(self,private,binary,public_key,binary_sha256,root_env):
        if os.getuid()!=0 or os.geteuid()!=0:raise ValueError('Explicit root fixture administrator required')
        if not hasattr(os,'pidfd_open') or not hasattr(signal,'pidfd_send_signal'):
            raise ValueError('Native Linux pidfd supervision required')
        self.private=Path(private);self.binary=Path(binary)
        protected_directory(self.private,0o700)
        force_command(self.binary,'/usr/bin/sudo')
        raw,info=read_regular(self.binary,128<<20)
        if info[3]!=0 or info[2]&0o022 or hashlib.sha256(raw).hexdigest()!=binary_sha256:
            raise ValueError('Protected matching worker candidate required')
        self.binary_sha=binary_sha256;self.public_key=canonical_public_key(public_key)
        self.env=dict(root_env)
        if set(self.env)-{'PATH','HOME','LC_ALL'}:raise ValueError('Closed root fixture environment required')
        self.user='anvssh'+secrets.token_hex(8)
        self.public=Path('/run')/('anv-ssh-'+self.user[6:])
        self.sudoers=Path('/etc/sudoers.d')/('anv-online-'+self.user)
        self.server=None;self.pidfd=None;self.log=None;self.entry=None;self.subreaper=None
        self.started=False;self.closed=False;self.owned={}

    def admin(self,argv,timeout=30):
        code,streams=bounded_native_run(argv,self.env,timeout=timeout,limit=65536)
        if code!=0:raise RuntimeError('Fixed administrator command refused; retain private fixture')
        return streams

    def _subreaper(self):
        # Only this disposable fixture process changes, never the system daemon.
        if children(os.getpid()):raise ValueError('Quiescent fixture process required before SSH supervision')
        library=ctypes.CDLL(None,use_errno=True)
        library.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
        library.prctl.restype=ctypes.c_int
        previous=ctypes.c_int()
        if library.prctl(37,ctypes.addressof(previous),0,0,0)!=0 or library.prctl(36,1,0,0,0)!=0:
            raise OSError(ctypes.get_errno(),'Fixture child-subreaper setup refused')
        self.subreaper=(library,previous.value)

    def start(self):
        if self.server is not None or self.started:raise ValueError('New SSH fixture only')
        for name in ['/usr/sbin/sshd','/usr/bin/ssh-keygen','/usr/sbin/useradd','/usr/sbin/userdel',
                     '/usr/sbin/groupdel','/usr/bin/sudo','/usr/sbin/visudo']:
            tool=Path(name).resolve(strict=True)
            protected_directory(tool.parent)
            info=tool.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                raise ValueError('Protected native administrator tools required')
        protected_directory(Path('/run/sshd'))
        protected_directory(self.sudoers.parent)
        for lookup in [pwd.getpwnam,grp.getgrnam]:
            try:lookup(self.user)
            except KeyError:pass
            else:raise ValueError('Existing account/group refused')
        if os.path.lexists(self.public) or os.path.lexists(self.sudoers):
            raise ValueError('Existing SSH fixture resources retained')
        self.public.mkdir(mode=0o755)
        self.public.chmod(0o755)
        protected_directory(self.public,0o755)
        script=self.public/'forced-worker'
        self.owned[script]=create(script,force_command(self.binary,'/usr/bin/sudo'),0o555)
        authorized=self.public/'authorized_keys'
        key_options=b'restrict,from="127.0.0.1",command="'+str(script).encode()+b'" '
        self.owned[authorized]=create(authorized,key_options+self.public_key+b'\n',0o644)
        self.admin(['/usr/sbin/useradd','--system','--no-create-home','--user-group',
                    '--home-dir',str(self.public),'--shell','/bin/sh','--password','!',self.user])
        self.entry=pwd.getpwnam(self.user)
        if (self.entry.pw_uid==0 or self.entry.pw_gid==0 or self.entry.pw_dir!=str(self.public) or
                self.entry.pw_shell!='/bin/sh' or set(os.getgrouplist(self.user,self.entry.pw_gid))!={self.entry.pw_gid}):
            raise ValueError('Dedicated non-admin service identity refused')
        self.owned[self.sudoers]=create(self.sudoers,sudoers_text(self.user,self.binary),0o440)
        self.admin(['/usr/sbin/visudo','-c','-f',str(self.sudoers)])
        host_key=self.private/'openssh-hostkey'
        self.admin(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','anv-isolated-worker','-f',str(host_key)])
        host_public,_=read_regular(Path(str(host_key)+'.pub'),1024)
        fields=host_public.split()
        host_wire=canonical_public_key(b' '.join(fields[:2])).split()[1].decode()
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as reservation:
            reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
        config=self.private/'openssh.conf'
        create(config,sshd_configuration(self.user,port,host_key,self.private/'openssh.pid',authorized,script),0o600)
        self.admin(['/usr/sbin/sshd','-t','-f',str(config)])
        self._subreaper()
        self.log=(self.private/'openssh-private.log').open('xb')
        os.fchmod(self.log.fileno(),0o600)
        self.server=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(config)],env=self.env,
                                     stdin=subprocess.DEVNULL,stdout=self.log,stderr=self.log,close_fds=True)
        self.pidfd=os.pidfd_open(self.server.pid,0)
        deadline=time.monotonic()+10
        while True:
            if self.server.poll() is not None or time.monotonic()>=deadline:
                raise RuntimeError('Owned OpenSSH startup refused; retain private fixture')
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=.2):pass
                break
            except (ConnectionRefusedError,TimeoutError):time.sleep(.02)
        self.started=True
        return {'address':f'127.0.0.1:{port}','user':self.user,'host_key':host_wire,
                'pid':self.server.pid,'binary_sha256':self.binary_sha,'transport':'openssh-forced-command'}

    def close(self):
        if self.closed:raise ValueError('SSH fixture already closed')
        if not self.started or self.server is None or self.server.poll() is not None:
            raise RuntimeError('OpenSSH setup/listener outcome unknown; resources retained')
        deadline=time.monotonic()+15
        while True:
            if self.server.poll() is not None:raise RuntimeError('Unexpected listener exit; resources retained')
            observed=children(os.getpid())
            if observed=={self.server.pid} and not children(self.server.pid) and not account_has_process(self.entry.pw_uid):break
            if time.monotonic()>=deadline:raise RuntimeError('Active/unknown SSH descendants; resources retained')
            time.sleep(.02)
        # pidfd names only the exact listener we started, never a reused PID or
        # process group. Adoption detects raced/orphaned sessions after shutdown.
        signal.pidfd_send_signal(self.pidfd,signal.SIGTERM)
        self.server.wait(timeout=10)
        if self.server.returncode not in (0,-signal.SIGTERM) or children(os.getpid()) or account_has_process(self.entry.pw_uid):
            raise RuntimeError('SSH join/adopted/account process outcome unknown; resources retained')
        current=pwd.getpwnam(self.user)
        group=grp.getgrnam(self.user)
        if (current!=self.entry or group.gr_gid!=self.entry.pw_gid or group.gr_mem or
                set(os.getgrouplist(self.user,self.entry.pw_gid))!={self.entry.pw_gid}):
            raise RuntimeError('Service identity changed; resources retained')
        for path,identity in self.owned.items():
            if read_regular(path)[1]!=identity:raise RuntimeError('Fixture file identity changed; resources retained')
        self.sudoers.unlink()
        self.admin(['/usr/sbin/userdel',self.user])
        try:pwd.getpwnam(self.user)
        except KeyError:pass
        else:raise RuntimeError('Owned service account removal unconfirmed')
        try:remaining=grp.getgrnam(self.user)
        except KeyError:pass
        else:
            if remaining.gr_gid!=self.entry.pw_gid or remaining.gr_mem:
                raise RuntimeError('Owned service group changed; retained')
            self.admin(['/usr/sbin/groupdel',self.user])
        try:grp.getgrnam(self.user)
        except KeyError:pass
        else:raise RuntimeError('Owned service group removal unconfirmed')
        for path in [self.public/'authorized_keys',self.public/'forced-worker']:path.unlink()
        self.public.rmdir()
        if children(os.getpid()):raise RuntimeError('Final adopted child outcome unknown')
        library,previous=self.subreaper
        if library.prctl(36,previous,0,0,0)!=0:raise OSError(ctypes.get_errno(),'Subreaper restoration refused')
        os.close(self.pidfd);self.pidfd=None
        self.log.close();self.closed=True
        return {'classification':'ACTUAL_OPENSSH_OWNED_LISTENER_AND_SERVICE_CLOSED',
                'transport':'openssh-forced-command','active':0,'binary_sha256':self.binary_sha,
                'listener_joined':True,'unknown_or_adopted_children':False,'service_account_removed':True,
                'sudoers_removed':True,'fixture_modified_global_sshd_or_default_keys':False,
                'full_product_completion':False,'vm_or_no_share_qualification':False}
