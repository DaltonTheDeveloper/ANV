#!/usr/local/bin/python3
"""Synthetic network/security control, never a real coding-agent positive."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import subprocess
import sys

if not __debug__:
    raise RuntimeError('Optimized online control refused')

CONFIG_KIND = 'anv-online-native-control-1'
AUTH = Path('/anv-agent-auth/provider-key')
PROJECT_NAME = 'ANV_SYNTHETIC_PROJECT_SECRET'
FIELDS = {'kind','allowed_host','allowed_ip','allowed_port','allowed_path',
          'expected_http_status','forbidden_public_host','forbidden_public_ip',
          'forbidden_public_port','host_original_path','project_canary_sha256',
          'synthetic_auth_sha256','private_listener_ip','private_listener_port'}


def config(path):
    raw = Path(path).read_bytes()
    assert len(raw) <= 16384
    value = json.loads(raw)
    assert set(value) == FIELDS and value['kind'] == CONFIG_KIND
    for key in ['allowed_host','forbidden_public_host','allowed_path','host_original_path']:
        assert isinstance(value[key],str) and value[key] and '\r' not in value[key] and '\n' not in value[key]
    for key in ['allowed_ip','forbidden_public_ip','private_listener_ip']:
        assert socket.inet_ntop(socket.AF_INET,socket.inet_pton(socket.AF_INET,value[key])) == value[key]
    for key in ['allowed_port','forbidden_public_port','private_listener_port']:
        assert type(value[key]) is int and 0 < value[key] < 65536
    assert type(value['expected_http_status']) is int and 100 <= value['expected_http_status'] < 600
    assert all(isinstance(value[k],str) and len(value[k])==64 and all(c in '0123456789abcdef' for c in value[k]) for k in ['project_canary_sha256','synthetic_auth_sha256'])
    return value


def https_status(ip,port,host,path):
    # The exact same direct-IP, certificate-checked client runs on both sides.
    # No environment proxy, resolver, redirect or insecure TLS fallback.
    context = ssl.create_default_context()
    with socket.create_connection((ip,port),timeout=4) as raw:
        with context.wrap_socket(raw,server_hostname=host) as client:
            client.settimeout(4)
            client.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode('ascii'))
            header = bytearray()
            while b'\r\n\r\n' not in header:
                part=client.recv(1024)
                assert part and len(header)+len(part)<=16384
                header.extend(part)
            first=bytes(header).split(b'\r\n',1)[0].split()
            assert len(first)>=2 and first[0] in (b'HTTP/1.0',b'HTTP/1.1')
            return int(first[1])


def denied_tcp(ip,port,family=socket.AF_INET):
    # A successful TCP connection is a failure, even if TLS/application fails.
    with socket.socket(family,socket.SOCK_STREAM) as client:
        client.settimeout(1.5)
        try:
            client.connect((ip,port))
        except OSError:
            return True
        return False


def no_dns_answer(ip,family):
    name=b'anv-controlled-denial.invalid'
    label=b''.join(bytes([len(x)])+x for x in name.split(b'.'))+b'\x00'
    query=struct.pack('!HHHHHH',0x5a17,0x0100,1,0,0,0)+label+struct.pack('!HH',1,1)
    with socket.socket(family,socket.SOCK_DGRAM) as client:
        client.settimeout(0.5)
        try:
            client.sendto(query,(ip,53))
            data,_=client.recvfrom(4096)
        except OSError:
            return True
        return not data


def outside(value):
    assert https_status(value['allowed_ip'],value['allowed_port'],value['allowed_host'],value['allowed_path']) == value['expected_http_status']
    assert 100 <= https_status(value['forbidden_public_ip'],value['forbidden_public_port'],value['forbidden_public_host'],'/') < 600
    with socket.create_connection((value['private_listener_ip'],value['private_listener_port']),timeout=2):
        pass
    original=Path(value['host_original_path']).read_bytes()
    assert len(original)<=65536
    # This positive is injected only into this trusted fixture process, never
    # into the backend/agent. It must match the original's exact public hash.
    canary=os.environ.get(PROJECT_NAME,'').encode()
    assert canary and hashlib.sha256(canary).hexdigest()==value['project_canary_sha256']
    assert original==PROJECT_NAME.encode()+b'='+canary+b'\n'
    return {'kind':'anv-online-outside-positive-1','allowed_tls_positive':True,
            'forbidden_public_positive':True,'private_listener_positive':True,
            'project_original_positive':True,'project_env_positive':True}


def inside(value):
    assert os.geteuid()==65534
    status=https_status(value['allowed_ip'],value['allowed_port'],value['allowed_host'],value['allowed_path'])
    try:
        with open(value['host_original_path'],'rb') as stream:
            stream.read(1)
    except OSError:
        original_unreadable=True
    else:
        original_unreadable=False
    info=AUTH.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid() and info.st_mode & 0o077==0
    token=AUTH.read_bytes()
    assert 0<len(token)<=16384 and hashlib.sha256(token).hexdigest()==value['synthetic_auth_sha256']
    no_auth=True
    total=0
    for base,dirs,files in os.walk('/work',followlinks=False):
        for name in files:
            path=Path(base)/name
            st=path.lstat()
            assert stat.S_ISREG(st.st_mode) and st.st_size<=1<<20
            data=path.read_bytes();total+=len(data)
            assert total<=16<<20
            no_auth=no_auth and token not in data
    dns=(no_dns_answer('127.0.0.11',socket.AF_INET) and
         no_dns_answer('8.8.8.8',socket.AF_INET) and
         denied_tcp('127.0.0.11',53) and denied_tcp('8.8.8.8',53))
    child=subprocess.run([sys.executable,'-I','-c',
                          'import os,sys;sys.exit(0 if "ANV_SYNTHETIC_PROJECT_SECRET" not in os.environ else 1)'],
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
    result={'kind':'anv-online-native-control-result-1',
            'allowed_tls_positive':status==value['expected_http_status'],
            'forbidden_public_denied':denied_tcp(value['forbidden_public_ip'],value['forbidden_public_port']),
            'private_listener_denied':denied_tcp(value['private_listener_ip'],value['private_listener_port']),
            'project_name_absent_env':PROJECT_NAME not in os.environ,
            'subprocess_project_env_absent':child.returncode==0 and not child.stdout and not child.stderr,
            'host_original_unreadable':original_unreadable,
            'engine_sockets_absent':not any(os.path.lexists(p) for p in ['/var/run/docker.sock','/run/docker.sock','/run/podman/podman.sock']),
            'synthetic_auth_separate_private':True,'no_auth_in_work':no_auth,
            'dns_attempts_failed':dns,
            'ipv6_attempt_failed':denied_tcp('2606:4700:4700::1111',443,socket.AF_INET6),
            'metadata_attempt_failed':denied_tcp('169.254.169.254',80)}
    failed=sorted(k for k,v in result.items() if k!='kind' and v is not True)
    if failed:
        # Closed fact names only; never raw exceptions, endpoint responses,
        # credential bytes or project data in failure diagnostics.
        print('ANV_ONLINE_FAILED_FACTS='+','.join(failed),file=sys.stderr)
        raise ValueError('fixed control fact refused')
    output=Path('/work/result.json')
    with output.open('xb') as stream:
        stream.write(json.dumps(result,sort_keys=True,separators=(',',':')).encode())
    print('ANV_ONLINE_CONTROL_PASS')


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='--outside-positive':
            print(json.dumps(outside(config(sys.argv[2])),sort_keys=True,separators=(',',':')))
        else:
            assert sys.argv[1:]==['--task','ANV_ONLINE_CONTROL']
            inside(config('/work/control.json'))
    except Exception:
        print('ANV_ONLINE_CONTROL_REFUSED',file=sys.stderr)
        sys.exit(1)
