#!/usr/bin/python3 -I
"""Prepare one fresh, explicit root-administered Linux Docker worker.

This installer accepts only a reviewed local binary/image and one transport
PUBLIC key. It never receives provider/project credentials, pulls an image,
uses an owner SSH agent, changes global sshd configuration or qualifies a VM.
Existing/partial installations are retained and refused, never repaired.
"""
import sys
if __name__ == '__main__' and not sys.flags.isolated:
    raise SystemExit('Run this trusted installer with /usr/bin/python3 -I')

import argparse
import base64
from contextlib import contextmanager
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import selectors
import socket
import stat
import struct
import subprocess
import time

PRIVATE = Path('/var/lib/anv-worker')
CONFIG = Path('/etc/anv')
SSH = Path('/etc/anv-worker-ssh')
BINARY = PRIVATE/'bin/anv'
STATE = PRIVATE/'state'
DESCRIPTION = PRIVATE/'worker-description.json'
CHECKPOINT = PRIVATE/'install-state.json'
SUDOERS = Path('/etc/sudoers.d/anv-worker')
UNIT = Path('/etc/systemd/system/anv-worker.service')
WANTS = Path('/etc/systemd/system/multi-user.target.wants/anv-worker.service')
SERVICE = 'anv-worker.service'
UNIT_SEARCH_ROOTS = tuple(Path(value) for value in ['/etc/systemd/system.control','/run/systemd/system.control',
    '/run/systemd/transient','/run/systemd/generator.early','/etc/systemd/system','/run/systemd/system',
    '/run/systemd/generator','/usr/local/lib/systemd/system','/usr/lib/systemd/system','/lib/systemd/system',
    '/run/systemd/generator.late'])
USER = 'anvworker'
WORKER_COMMAND = '/usr/local/libexec/anv remote-worker /etc/anv/remote-worker.json'
CONFIG_FILE = CONFIG/'remote-worker.json'
WORKER_ACTION = 'remote-worker'
DESCRIBE_ACTION = 'remote-describe'
ROLE = 'coding'
ENV = {'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME':'/nonexistent', 'LC_ALL':'C'}
TOOLS = ['/usr/sbin/sshd','/usr/bin/ssh-keygen','/usr/sbin/useradd',
         '/usr/sbin/visudo','/usr/bin/sudo','/usr/bin/env','/bin/sh',
         '/usr/bin/systemctl','/usr/bin/docker']
PREFLIGHT_STAGES = {'preflight-platform','preflight-directories','preflight-collisions',
    'preflight-unit-files','preflight-unit-loaded','preflight-binary','preflight-transport-key',
    'preflight-online-policy','preflight-application-approval','preflight-image','preflight-post-image-collisions','preflight-listen',
    'preflight-tool-sshd','preflight-tool-ssh-keygen','preflight-tool-useradd','preflight-tool-visudo',
    'preflight-tool-sudo','preflight-tool-env','preflight-tool-sh','preflight-tool-systemctl','preflight-tool-docker'}
STAGES = PREFLIGHT_STAGES | {'preflight','reserve','directories','files','account','host-key',
          'admin-validation','description','activation','final-validation','prepared'}


class Refused(Exception):
    def __init__(self,stage='preflight'):
        self.stage=stage if stage in STAGES else 'preflight'
        super().__init__('Worker installation refused at '+self.stage+'; created resources retained; no automatic cleanup or qualification')


class ClosedParser(argparse.ArgumentParser):
    def error(self,message):
        raise Refused()


def require(condition):
    if not condition:
        raise Refused('Worker installation refused')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def configure_role(role):
    # Process-local fixed namespaces only. main accepts one installation; tests
    # may explicitly restore coding. No input path, environment or discovery can
    # select a layout. All custody/activation checks below remain shared.
    require(role in ('coding','application'))
    global PRIVATE,CONFIG,SSH,BINARY,STATE,DESCRIPTION,CHECKPOINT,SUDOERS,UNIT,WANTS,SERVICE,USER
    global WORKER_COMMAND,CONFIG_FILE,WORKER_ACTION,DESCRIBE_ACTION,ROLE
    ROLE=role
    application=role=='application'
    stem='anv-application-worker' if application else 'anv-worker'
    PRIVATE=Path('/var/lib')/stem
    CONFIG=Path('/etc/anv-application' if application else '/etc/anv')
    SSH=Path('/etc/anv-application-ssh' if application else '/etc/anv-worker-ssh')
    BINARY=PRIVATE/'bin/anv';STATE=PRIVATE/'state'
    DESCRIPTION=PRIVATE/'worker-description.json';CHECKPOINT=PRIVATE/'install-state.json'
    SUDOERS=Path('/etc/sudoers.d')/stem
    SERVICE=stem+'.service';UNIT=Path('/etc/systemd/system')/SERVICE
    WANTS=Path('/etc/systemd/system/multi-user.target.wants')/SERVICE
    USER='anvappworker' if application else 'anvworker'
    WORKER_ACTION='trusted-app-worker' if application else 'remote-worker'
    DESCRIBE_ACTION='trusted-app-describe' if application else 'remote-describe'
    CONFIG_FILE=CONFIG/('worker.json' if application else 'remote-worker.json')
    WORKER_COMMAND='/usr/local/libexec/anv '+WORKER_ACTION+' '+str(CONFIG_FILE)


def application_keys(raw):
    require(isinstance(raw,str) and 1<=len(raw)<=16512)
    names=raw.split(',')
    require(1<=len(names)<=128 and names==sorted(names) and len({n.upper() for n in names})==len(names))
    prefixes=('LD_','DYLD_','_RLD_','PYTHON','NODE','NPM_CONFIG_','RUBY','GEM_','BUNDLE_',
              'PERL','PHP','JAVA_','JDK_','_JAVA_','DOTNET_','COMPLUS_','XDG_','SSH_',
              'DOCKER_','LC_','NSS_','MALLOC_')
    reserved={'PATH','HOME','USER','LOGNAME','SHELL','PWD','OLDPWD','TMP','TMPDIR','TEMP','IFS','ENV',
              'BASH_ENV','BASHOPTS','CDPATH','SHELLOPTS','PROMPT_COMMAND','TERM','TERMCAP','COLORTERM','GODEBUG',
              'GOTRACEBACK','GOGC','GOMEMLIMIT','GOENV','GOTOOLCHAIN','GOPATH','GOMODCACHE','CONTAINER_HOST',
              'GCONV_PATH','LOCPATH','NLSPATH','GLIBC_TUNABLES','LIBPATH','SHLIB_PATH','TZ','TZDIR',
              'HOSTALIASES','LOCALDOMAIN','RES_OPTIONS','LANG','LANGUAGE','CHARSET','CLASSPATH','PHPRC'}
    require(all(re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',n) and n.upper() not in reserved
                and not n.upper().startswith(prefixes) for n in names))
    return names


def identity(value):
    return (value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,
            value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)


def absolute(value):
    p=Path(value)
    require(p.is_absolute() and str(p)==os.path.normpath(str(p)) and '\x00' not in str(p))
    for parent in p.parents:
        info=parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
    return p


def protected_directory(path):
    for p in [path,*path.parents]:
        info=p.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                and info.st_uid==0 and info.st_mode&0o022==0)


def read_regular(path,limit,private=False):
    path=absolute(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=limit)
        if private:
            require(before.st_uid==0 and before.st_mode&0o077==0)
        raw=bytearray()
        while len(raw)<=limit:
            data=os.read(fd,min(65536,limit+1-len(raw)))
            if not data:break
            raw.extend(data)
        require(identity(before)==identity(os.fstat(fd)) and len(raw)==before.st_size
                and identity(before)==identity(path.lstat()))
        return bytes(raw),identity(before)
    finally:
        os.close(fd)


def public_key(raw):
    line=raw[:-1] if raw.endswith(b'\n') else raw
    require(b'\n' not in line and b'\r' not in line)
    fields=line.split(b' ')
    require(len(fields)==2 and fields[0]==b'ssh-ed25519')
    try:
        wire=base64.b64decode(fields[1],validate=True)
    except (ValueError,TypeError):
        raise Refused('Transport public key refused') from None
    require(len(wire)==51 and wire[:19]==b'\0\0\0\x0bssh-ed25519\0\0\0\x20'
            and base64.b64encode(wire)==fields[1])
    return b'ssh-ed25519 '+fields[1]


DENIED_NETWORKS=tuple(ipaddress.IPv4Network(value) for value in [
    '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
    '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16',
    '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4'])


def online_policy(raw,expected):
    """Public setup syntax only; the native worker revalidates before Ready/auth."""
    def unique(rows):
        value={}
        for key,item in rows:
            require(key not in value);value[key]=item
        return value
    require(0<len(raw)<=16384 and digest(raw)==expected)
    value=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(value,dict) and set(value)=={'kind','destinations'} and value['kind']=='anv-direct-ip-egress-1')
    destinations=value['destinations'];require(type(destinations) is list and 1<=len(destinations)<=8)
    hosts=set();total=0;canonical=[]
    for row in destinations:
        require(isinstance(row,dict) and set(row)=={'host','addresses','port'})
        host,addresses,port=row['host'],row['addresses'],row['port']
        require(type(host) is str and 3<=len(host)<=253 and '.' in host and host not in hosts)
        require(all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in host.split('.')))
        try:ipaddress.ip_address(host)
        except ValueError:pass
        else:raise Refused()
        hosts.add(host)
        require(type(port) is int and 1<=port<=65535 and port not in (53,853)
                and type(addresses) is list and 1<=len(addresses)<=8)
        seen=set()
        for text in addresses:
            require(type(text) is str)
            address=ipaddress.IPv4Address(text)
            require(str(address)==text and not any(address in net for net in DENIED_NETWORKS) and text not in seen)
            seen.add(text);total+=1
        canonical.append({'host':host,'addresses':addresses,'port':port})
    require(total<=32 and json.dumps({'kind':'anv-direct-ip-egress-1','destinations':canonical},separators=(',',':')).encode()==raw)
    return raw


def native_binary(raw):
    require(len(raw)>=64 and raw[:6]==b'\x7fELF\x02\x01')
    machine={'x86_64':62,'amd64':62,'aarch64':183,'arm64':183}.get(platform.machine().lower())
    require(machine is not None and struct.unpack_from('<H',raw,18)[0]==machine
            and struct.unpack_from('<H',raw,16)[0] in (2,3))


def bounded_run(argv,timeout=30,limit=65536):
    """Exact owned child and complete bounded pipes; never print raw captures."""
    child=subprocess.Popen(list(map(str,argv)),env=ENV,stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           close_fds=True,bufsize=0)
    selector=None
    channels={'stdout':bytearray(),'stderr':bytearray()}
    deadline=time.monotonic()+timeout
    failed=True
    try:
        selector=selectors.DefaultSelector()
        for name,stream in [('stdout',child.stdout),('stderr',child.stderr)]:
            os.set_blocking(stream.fileno(),False)
            selector.register(stream,selectors.EVENT_READ,name)
        while selector.get_map():
            remaining=deadline-time.monotonic()
            require(remaining>0)
            for key,_ in selector.select(min(remaining,.1)):
                data=os.read(key.fileobj.fileno(),min(4096,limit+1-sum(map(len,channels.values()))))
                if data:
                    channels[key.data].extend(data)
                    require(sum(map(len,channels.values()))<=limit)
                else:
                    selector.unregister(key.fileobj)
        require(time.monotonic()<deadline)
        remaining=deadline-time.monotonic();require(remaining>0)
        code=child.wait(timeout=remaining)
        require(time.monotonic()<deadline)
        failed=False
        return code,{name:bytes(raw) for name,raw in channels.items()}
    finally:
        errors=[]
        if failed:
            try:
                if child.poll() is None:child.kill()  # Original owned, unreaped Popen child only.
            except BaseException as e:errors.append(e)
        for stream in [child.stdout,child.stderr]:
            try:stream.close()
            except BaseException as e:errors.append(e)
        if selector is not None:
            try:selector.close()
            except BaseException as e:errors.append(e)
        try:child.wait(timeout=5)
        except BaseException as e:errors.append(e)
        if errors and not failed:raise Refused('Owned installer command closure refused')


def command(argv,timeout=30,empty=True):
    code,streams=bounded_run(argv,timeout)
    require(code==0 and (not empty or not streams['stderr']))
    return streams['stdout']


def forced_entry():
    return ('#!/bin/sh\nset -eu\n'
            '[ "${SSH_ORIGINAL_COMMAND-}" = "'+WORKER_COMMAND+'" ] || exit 126\n'
            'exec /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C '
            '/usr/bin/sudo -n -- '+str(BINARY)+' '+WORKER_ACTION+' '+str(CONFIG_FILE)+'\n').encode()


def sudoers_text():
    return ('Defaults:'+USER+' !requiretty,lecture=never,env_reset\n'
            +USER+' ALL=(root) NOPASSWD: '+str(BINARY)+' '+WORKER_ACTION+' '+str(CONFIG_FILE)+'\n').encode()


def sshd_text(address,port):
    return ('\n'.join([
        'AddressFamily inet',f'Port {port}',f'ListenAddress {address}',
        f'HostKey {SSH}/host_key',f'PidFile {PRIVATE}/sshd.pid',
        f'AuthorizedKeysFile {SSH}/authorized_keys',f'AllowUsers {USER}',
        'StrictModes yes','PermitRootLogin no','AuthenticationMethods publickey',
        'PubkeyAuthentication yes','PasswordAuthentication no','KbdInteractiveAuthentication no',
        'PermitEmptyPasswords no','UsePAM yes','PermitUserEnvironment no','PermitUserRC no',
        'DisableForwarding yes','AllowTcpForwarding no','AllowStreamLocalForwarding no',
        'AllowAgentForwarding no','X11Forwarding no','PermitTunnel no','GatewayPorts no',
        'PermitTTY no','PermitOpen none','UseDNS no','PrintMotd no','PrintLastLog no','Banner none',
        'MaxAuthTries 2','MaxSessions 1','MaxStartups 2:100:2','LoginGraceTime 15',
        'HostKeyAlgorithms ssh-ed25519','PubkeyAcceptedAlgorithms ssh-ed25519',
        'LogLevel ERROR',f'ForceCommand {SSH}/forced-worker',''])).encode()


def unit_text():
    # Namespace sandboxing here would violate the existing native guard's host
    # namespace binding. Guest isolation remains the unchanged guard's job.
    return ('[Unit]\nDescription=ANV explicit restricted Linux worker\nAfter=network.target docker.service\n'
            '[Service]\nType=exec\nExecStart=/usr/sbin/sshd -D -e -f '+str(SSH/'sshd_config')+'\n'
            'Restart=no\nKillMode=control-group\nTimeoutStopSec=75\nUMask=0077\nStandardInput=null\n'
            'StandardOutput=null\nStandardError=journal\n'
            '[Install]\nWantedBy=multi-user.target\n').encode()


def parse(args):
    p=ClosedParser(description=__doc__,allow_abbrev=False)
    for name in ['binary','binary-sha','image','transport-public-key','listen-address','port']:
        p.add_argument('--'+name,required=True)
    p.add_argument('--online-policy')
    p.add_argument('--online-policy-sha')
    p.add_argument('--role',choices=['coding','application'],default='coding')
    p.add_argument('--application-authority')
    p.add_argument('--application-authority-sha')
    p.add_argument('--application-manifest')
    p.add_argument('--application-data-keys')
    p.add_argument('--activate',action='store_true')
    args=list(args)
    flags=[value.split('=',1)[0] for value in args if value.startswith('--')]
    require(len(flags)==len(set(flags)))
    a=p.parse_args(args)
    require(re.fullmatch('[0-9a-f]{64}',a.binary_sha) and re.fullmatch('sha256:[0-9a-f]{64}',a.image))
    require((a.online_policy is None)==(a.online_policy_sha is None))
    require(a.online_policy_sha is None or re.fullmatch('[0-9a-f]{64}',a.online_policy_sha))
    application_fields=[a.application_authority,a.application_authority_sha,a.application_manifest,a.application_data_keys]
    if a.role=='application':
        require(all(x is not None for x in application_fields) and a.online_policy is None)
        require(re.fullmatch('[0-9a-f]{64}',a.application_authority_sha)
                and re.fullmatch('[0-9a-f]{64}',a.application_manifest))
        a.application_data_keys=application_keys(a.application_data_keys)
    else:require(all(x is None for x in application_fields))
    try:address=ipaddress.IPv4Address(a.listen_address)
    except ValueError:raise Refused('Explicit IPv4 listener required') from None
    require(str(address)==a.listen_address and not address.is_multicast and not address.is_unspecified
            and int(address)!=0xffffffff and re.fullmatch('[1-9][0-9]{0,4}',a.port))
    a.port=int(a.port)
    require(1024<=a.port<=65535)
    # Syntax only here. Privilege/platform refusal precedes all input-file I/O.
    for field in ['binary','transport_public_key']+(['online_policy'] if a.online_policy is not None else [])+(['application_authority'] if a.role=='application' else []):
        value=Path(getattr(a,field))
        require(value.is_absolute() and str(value)==os.path.normpath(str(value)) and '\x00' not in str(value))
        setattr(a,field,value)
    return a


def effective_unit_is_ours():
    require(command(['/usr/bin/systemctl','show','--property=FragmentPath','--value',SERVICE])==str(UNIT).encode()+b'\n')
    # FragmentPath alone does not describe unit/prefix/type drop-ins. The
    # manager's resolved list covers its actual search paths before any start.
    require(command(['/usr/bin/systemctl','show','--property=DropInPaths','--value',SERVICE]) in (b'',b'\n'))


def collisions():
    for path in [PRIVATE,CONFIG,SSH,SUDOERS,UNIT,WANTS,Path('/run/systemd/transient')/SERVICE]:
        require(not os.path.lexists(path))
    stem=SERVICE.removesuffix('.service')
    prefixes=[stem[:i+1]+'.service.d' for i,c in enumerate(stem) if c=='-']
    for root in UNIT_SEARCH_ROOTS:
        for name in [SERVICE,SERVICE+'.d',*prefixes,'service.d',SERVICE+'.wants',SERVICE+'.requires',SERVICE+'.upholds']:
            require(not os.path.lexists(root/name))
    for lookup in [pwd.getpwnam,grp.getgrnam]:
        try:lookup(USER)
        except KeyError:continue
        raise Refused('Existing service identity refused')


@contextmanager
def preflight_at(stage):
    # Closed failure-only hint. No captured command/error/input data is rendered.
    require(stage in PREFLIGHT_STAGES)
    try:
        yield
    except (Exception,KeyboardInterrupt):
        raise Refused(stage) from None


def unit_inventory_absent(kind):
    require(kind in ('list-unit-files','list-units'))
    code,streams=bounded_run(['/usr/bin/systemctl',kind,'--all','--full','--no-legend','--no-pager',SERVICE])
    # systemd list-unit-files returns ENOENT/exit1 for zero matching files.
    # This is an absence observation only with BOTH complete streams empty.
    allowed=(0,1) if kind=='list-unit-files' else (0,)
    require(type(code) is int and code in allowed and streams=={'stdout':b'','stderr':b''})


def preflight(a):
    with preflight_at('preflight-platform'):
        require(sys.platform=='linux' and os.getuid()==os.geteuid()==0)
        require(b'microsoft' not in Path('/proc/sys/kernel/osrelease').read_bytes().lower())
        require(Path('/proc/1/comm').read_bytes()==b'systemd\n')
    with preflight_at('preflight-directories'):
        for path in [PRIVATE.parent,CONFIG.parent,SSH.parent,SUDOERS.parent,UNIT.parent,Path('/run/sshd')]:
            protected_directory(path)
    for name in TOOLS:
        with preflight_at('preflight-tool-'+Path(name).name):
            tool=Path(name).resolve(strict=True)
            protected_directory(tool.parent)
            info=tool.stat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode&0o022==0)
    with preflight_at('preflight-collisions'):
        collisions()
    for kind,stage in [('list-unit-files','preflight-unit-files'),('list-units','preflight-unit-loaded')]:
        with preflight_at(stage):
            unit_inventory_absent(kind)
    with preflight_at('preflight-binary'):
        binary,binary_id=read_regular(a.binary,128<<20)
        require(digest(binary)==a.binary_sha)
        native_binary(binary)
        require(binary_id[2] & (stat.S_ISUID|stat.S_ISGID)==0)
    with preflight_at('preflight-transport-key'):
        transport,transport_id=read_regular(a.transport_public_key,1024)
        key=public_key(transport)
    policy,policy_id=None,None
    if a.online_policy is not None:
        with preflight_at('preflight-online-policy'):
            policy,policy_id=read_regular(a.online_policy,16384)
            online_policy(policy,a.online_policy_sha)
    authority,authority_id=None,None
    if a.role=='application':
        with preflight_at('preflight-application-approval'):
            authority,authority_id=read_regular(a.application_authority,32)
            require(len(authority)==32 and digest(authority)==a.application_authority_sha)
    # An explicitly absent protected config path prevents host Docker auth/config
    # discovery. Image inspect is read-only; there is no pull or registry path.
    with preflight_at('preflight-image'):
        image=command(['/usr/bin/docker','--config',PRIVATE/'docker-client','--host=unix:///var/run/docker.sock',
                       'image','inspect','--format={{.Id}}',a.image],timeout=10)
        require(image==a.image.encode()+b'\n')
        if a.role=='application':
            label=command(['/usr/bin/docker','--config',PRIVATE/'docker-client','--host=unix:///var/run/docker.sock',
                           'image','inspect','--format={{index .Config.Labels "org.anv.manifest.sha256"}}',a.image],timeout=10)
            require(label==a.application_manifest.encode()+b'\n')
    with preflight_at('preflight-post-image-collisions'):
        collisions()  # Also refuse any unexpected persistent effect of a prerequisite.
    with preflight_at('preflight-listen'):
        lease=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            lease.bind((a.listen_address,a.port))
            return binary,binary_id,key,transport_id,policy,policy_id,authority,authority_id,lease
        except BaseException:
            lease.close()
            raise


def sync_directory(path):
    protected_directory(path)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)


class Installation:
    def __init__(self):
        self.stage='reserve';self.dirs={};self.files={};self.checkpoint=None
        self.fd=None;self.account_created=False;self.active=False;self.account=None

    def directory(self,path,mode):
        os.mkdir(path,0o700)  # Exclusive common namespace reserves all following mutations.
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            os.fchown(fd,0,0);os.fchmod(fd,mode);os.fsync(fd)
            info=os.fstat(fd)
            require(info.st_uid==0 and stat.S_IMODE(info.st_mode)==mode and stat.S_ISDIR(info.st_mode))
            self.dirs[path]=(fd,(info.st_dev,info.st_ino,mode))
            sync_directory(path.parent)
        except BaseException:
            self.dirs.pop(path,None)
            os.close(fd);raise

    def current_directories(self):
        for path,(fd,(dev,ino,mode)) in self.dirs.items():
            named=path.lstat();held=os.fstat(fd)
            require((named.st_dev,named.st_ino)==(dev,ino)==(held.st_dev,held.st_ino)
                    and stat.S_ISDIR(named.st_mode) and not stat.S_ISLNK(named.st_mode)
                    and named.st_uid==held.st_uid==0 and stat.S_IMODE(named.st_mode)==stat.S_IMODE(held.st_mode)==mode)

    def write(self,path,raw,mode):
        self.current_directories()
        if path.parent in self.dirs:
            root=self.dirs[path.parent][0]
            fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=root)
        else:
            protected_directory(path.parent)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
        try:
            os.fchown(fd,0,0);os.fchmod(fd,mode)
            pending=memoryview(raw)
            while pending:
                n=os.write(fd,pending);require(n>0);pending=pending[n:]
            os.fsync(fd)
            info=os.fstat(fd)
            require(info.st_uid==0 and stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==mode)
        finally:os.close(fd)
        self.files[path]=(digest(raw),mode,identity(info))
        sync_directory(path.parent)

    def checkpoint_open(self):
        self.fd=os.open(CHECKPOINT,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        os.fchown(self.fd,0,0);os.fchmod(self.fd,0o600)
        self.checkpoint=(os.fstat(self.fd).st_dev,os.fstat(self.fd).st_ino)
        self.record()

    def record(self):
        if self.fd is None:return
        self.current_directories()
        named=CHECKPOINT.lstat();held=os.fstat(self.fd)
        require((named.st_dev,named.st_ino)==self.checkpoint==(held.st_dev,held.st_ino)
                and held.st_uid==0 and stat.S_IMODE(held.st_mode)==0o600 and held.st_nlink==1)
        raw=(json.dumps({'kind':'anv-application-worker-install-state-1' if ROLE=='application' else 'anv-worker-install-state-1','last_stage':self.stage,
                        'account_created_observed':self.account_created,'service_active_observed':self.active,
                        'files':{str(p):{'sha256':h,'mode':m,'device':native[0],'inode':native[1]} for p,(h,m,native) in self.files.items()},
                        'observation_only':True,'worker_capability_verified':False,'cleanup_authority':False,
                        'vm_no_share_qualified':False,'full_product_completion':False},separators=(',',':'))+'\n').encode()
        require(len(raw)<=16384)
        os.lseek(self.fd,0,os.SEEK_SET);os.ftruncate(self.fd,0)
        view=memoryview(raw)
        while view:
            n=os.write(self.fd,view);require(n>0);view=view[n:]
        os.fsync(self.fd)

    def phase(self,value):
        require(value in STAGES);self.stage=value;self.record()

    def verify(self):
        self.current_directories()
        inventory={PRIVATE:{'bin','state','install-state.json','worker-description.json'},
                   PRIVATE/'bin':{'anv'},SSH:{'forced-worker','authorized_keys','sshd_config','host_key','host_key.pub'},
                   CONFIG:{CONFIG_FILE.name}}
        if CONFIG/'online-policy.json' in self.files:inventory[CONFIG].add('online-policy.json')
        for directory,expected in inventory.items():
            actual=set(os.listdir(self.dirs[directory][0]))
            if directory==PRIVATE and self.active:actual.discard('sshd.pid')
            require(actual==expected)
        if not self.active:require(not os.listdir(self.dirs[STATE][0]))
        for path,(expected,mode,native) in self.files.items():
            raw,info=read_regular(path,128<<20)
            require(digest(raw)==expected and info==native and info[3]==0 and stat.S_IMODE(info[2])==mode)

    def verify_account(self):
        if self.account is not None:
            entry=pwd.getpwnam(USER);group=grp.getgrnam(USER)
            require((entry.pw_uid,entry.pw_gid,entry.pw_dir,entry.pw_shell)==self.account
                    and group.gr_gid==entry.pw_gid and not group.gr_mem
                    and set(os.getgrouplist(USER,entry.pw_gid))=={entry.pw_gid})

    def close(self):
        errors=[]
        if self.fd is not None:
            try:os.fsync(self.fd)
            except BaseException as e:errors.append(e)
            try:os.close(self.fd)
            except BaseException as e:errors.append(e)
            self.fd=None
        for fd,_ in self.dirs.values():
            try:os.fsync(fd)
            except BaseException as e:errors.append(e)
            try:os.close(fd)
            except BaseException as e:errors.append(e)
        self.dirs={}
        require(not errors)


def configuration(a,authority=None):
    if a.role=='application':
        require(isinstance(authority,bytes) and len(authority)==32
                and digest(authority)==a.application_authority_sha)
        return {'kind':'anv-guarded-application-worker-config-1','backend':'docker','image':a.image,
                'manifest_sha256':a.application_manifest,'state_parent':str(STATE),
                'authority':base64.b64encode(authority).decode(),'data_keys':a.application_data_keys}
    require(authority is None)
    cfg={'kind':'anv-public-finite-worker-config-1','backend':'docker','image':a.image,
         'state_parent':str(STATE),'podman_profile':''}
    if a.online_policy_sha is not None:cfg['online_policy_sha256']=a.online_policy_sha
    return cfg


def validate_description(raw,a,cfg_raw):
    require(0<len(raw)<=16384)
    value=json.loads(raw)
    if a.role=='application':
        require(isinstance(value,dict) and set(value)=={'kind','worker','backend','image','manifest_sha256','authority_sha256','data_keys'}
                and value['kind']=='anv-guarded-application-description-1'
                and value['backend']=='docker' and value['image']==a.image
                and value['manifest_sha256']==a.application_manifest
                and value['authority_sha256']==a.application_authority_sha
                and value['data_keys']==a.application_data_keys)
        w=value['worker']
        require(isinstance(w,dict) and set(w)=={'machine','boot','architecture','worker_sha256','config_sha256'}
                and isinstance(w['machine'],str) and re.fullmatch('[0-9a-f]{32}',w['machine'])
                and isinstance(w['boot'],str) and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',w['boot'])
                and w['architecture']=={'x86_64':'amd64','aarch64':'arm64'}[platform.machine()]
                and w['worker_sha256']==a.binary_sha and w['config_sha256']==digest(cfg_raw))
    else:
        # Preserve the coding installer's existing public description contract.
        require(len(raw)<=8192 and isinstance(value,dict) and set(value)=={'kind','machine','boot','architecture','worker_sha256','config_sha256','backend','image'}
                and value['kind']=='anv-public-worker-description-1' and value['worker_sha256']==a.binary_sha
                and value['config_sha256']==digest(cfg_raw) and value['backend']=='docker' and value['image']==a.image)
    require(json.dumps(value,separators=(',',':')).encode()==raw)
    return value


def install(a):
    configure_role(a.role)
    binary,binary_id,key,transport_id,policy,policy_id,authority,authority_id,lease=preflight(a)
    state=Installation()
    try:
        state.directory(PRIVATE,0o700)
        state.checkpoint_open()
        state.phase('directories')
        for path,mode in [(PRIVATE/'bin',0o700),(STATE,0o700),(CONFIG,0o700),(SSH,0o755)]:state.directory(path,mode)
        state.phase('files')
        state.write(BINARY,binary,0o500)
        cfg=configuration(a,authority)
        cfg_raw=json.dumps(cfg,separators=(',',':')).encode()
        state.write(CONFIG_FILE,cfg_raw,0o600)
        if policy is not None:state.write(CONFIG/'online-policy.json',policy,0o600)
        state.write(SSH/'forced-worker',forced_entry(),0o555)
        state.write(SSH/'authorized_keys',b'restrict,command="'+str(SSH/'forced-worker').encode()+b'" '+key+b'\n',0o644)
        state.write(SSH/'sshd_config',sshd_text(a.listen_address,a.port),0o600)
        state.write(SUDOERS,sudoers_text(),0o440)
        state.write(UNIT,unit_text(),0o644)
        state.phase('account')
        command(['/usr/sbin/useradd','--system','--no-create-home','--user-group',
                 '--home-dir',SSH,'--shell','/bin/sh','--password','!',USER])
        entry=pwd.getpwnam(USER);group=grp.getgrnam(USER)
        require(entry.pw_uid!=0 and entry.pw_gid==group.gr_gid!=0 and not group.gr_mem
                and entry.pw_dir==str(SSH) and entry.pw_shell=='/bin/sh'
                and set(os.getgrouplist(USER,entry.pw_gid))=={entry.pw_gid})
        state.account=(entry.pw_uid,entry.pw_gid,entry.pw_dir,entry.pw_shell)
        state.account_created=True;state.record()
        state.phase('host-key')
        command(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','anv-worker-host','-f',SSH/'host_key'])
        for path,mode in [(SSH/'host_key',0o600),(SSH/'host_key.pub',0o644)]:
            raw,info=read_regular(path,16384,private=mode==0o600)
            require(info[3]==0 and stat.S_IMODE(info[2])&~mode==0)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            try:
                require(identity(os.fstat(fd))==info)
                os.fchown(fd,0,0);os.fchmod(fd,mode);os.fsync(fd)
                native=identity(os.fstat(fd))
            finally:os.close(fd)
            state.files[path]=(digest(raw),mode,native)
        sync_directory(SSH)
        host_raw,_=read_regular(SSH/'host_key.pub',1024)
        fields=host_raw.split()
        require(len(fields)==3 and fields[2]==b'anv-worker-host')
        host_wire=public_key(b' '.join(fields[:2])).split(b' ')[1].decode()
        state.phase('admin-validation')
        command(['/usr/sbin/visudo','-c','-f',SUDOERS])
        command(['/usr/sbin/sshd','-t','-f',SSH/'sshd_config'])
        state.phase('description')
        description=command([BINARY,DESCRIBE_ACTION,CONFIG_FILE])
        validate_description(description,a,cfg_raw)
        state.write(DESCRIPTION,description,0o600)
        state.phase('final-validation');state.verify();state.verify_account()
        now,now_id=read_regular(a.binary,128<<20)
        require(now_id==binary_id and digest(now)==a.binary_sha)
        now,now_id=read_regular(a.transport_public_key,1024)
        require(now_id==transport_id and public_key(now)==key)
        if a.online_policy is not None:
            now,now_id=read_regular(a.online_policy,16384)
            require(now_id==policy_id and now==policy)
        if a.role=='application':
            now,now_id=read_regular(a.application_authority,32)
            require(now_id==authority_id and now==authority and digest(now)==a.application_authority_sha)
        if a.activate:
            state.phase('activation')
            lease.close();lease=None
            command(['/usr/bin/systemctl','daemon-reload'])
            effective_unit_is_ours()
            command(['/usr/bin/systemctl','--quiet','start',SERVICE])
            require(command(['/usr/bin/systemctl','is-active',SERVICE])==b'active\n')
            state.active=True;state.record()
            command(['/usr/bin/systemctl','--quiet','enable',SERVICE])
            require(command(['/usr/bin/systemctl','is-enabled',SERVICE])==b'enabled\n')
            require(WANTS.is_symlink() and str(WANTS.readlink()) in (str(UNIT),'../'+SERVICE))
        state.phase('prepared');state.verify();state.verify_account()
        result={'kind':'anv-application-worker-install-result-1' if a.role=='application' else 'anv-worker-install-result-1','configuration_prepared':True,
                'activation_requested':a.activate,'service_active_observed':state.active,
                'description_file':str(DESCRIPTION),'description_sha256':digest(description),
                'host_key_wire_base64':host_wire,'user':USER,'listen_address':a.listen_address,'port':a.port,
                'image':a.image,'worker_sha256':a.binary_sha,'service':SERVICE,
                'source_free_client_check_passed':False,'provider_credentials_received':False,
                'vm_no_share_qualified':False,'full_product_completion':False}
        if a.role=='application':
            result.update(manifest_sha256=a.application_manifest,authority_sha256=a.application_authority_sha,
                          data_keys=a.application_data_keys,application_credentials_received=False)
        state.close()
        if lease is not None:lease.close();lease=None
        return result
    except BaseException:
        try:state.record()
        except BaseException:pass  # Private checkpoint may itself be unavailable; never a success claim.
        try:state.close()
        except BaseException:pass
        raise Refused(state.stage) from None
    finally:
        if lease is not None:lease.close()


def main(args=None,out=None):
    result=install(parse(sys.argv[1:] if args is None else args))
    stream=sys.stdout if out is None else out
    raw=json.dumps(result,separators=(',',':'))+'\n'
    require(stream.write(raw)==len(raw));stream.flush()
    return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as failure:
        stage=failure.stage if isinstance(failure,Refused) else 'preflight'
        print('Worker installation refused at '+stage+'; created resources may remain; no automatic cleanup or worker qualification',file=sys.stderr)
        raise SystemExit(1)
