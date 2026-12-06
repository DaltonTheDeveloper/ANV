"""Copy ONLY two reviewed static Linux binaries into a fresh public context.

No program, container, app, vault, challenge, selected value or network executes
or is read here. Build/review the image BEFORE generating synthetic A/B values.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

LIMIT=128<<20
PATH='PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


def require(condition):
    if not condition:raise ValueError('Trusted application context refused')


def public_binary(name,expected,architecture):
    require(isinstance(expected,str) and re.fullmatch('[0-9a-f]{64}',expected))
    path=Path(name)
    require(path.is_absolute() and str(path)==os.path.normpath(str(path)))
    for parent in path.parents:
        info=parent.lstat();require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and 64<=first.st_size<=LIMIT)
        data=bytearray()
        while len(data)<=LIMIT:
            part=os.read(fd,min(65536,LIMIT+1-len(data)))
            if not part:break
            data.extend(part)
        stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        require(stamp(first)==stamp(os.fstat(fd))==stamp(path.lstat()) and len(data)==first.st_size and hashlib.sha256(data).hexdigest()==expected)
    finally:os.close(fd)
    require(data[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',data,18)[0]=={'amd64':62,'arm64':183}[architecture] and struct.unpack_from('<H',data,16)[0] in (2,3))
    phoff=struct.unpack_from('<Q',data,32)[0];entry_size,count=struct.unpack_from('<HH',data,54)
    require(entry_size==56 and 1<=count<=256 and phoff>=64 and phoff+entry_size*count<=len(data))
    for i in range(count):
        require(struct.unpack_from('<I',data,phoff+i*entry_size)[0] not in (2,3))  # PT_DYNAMIC/PT_INTERP
    return bytes(data)


def create(path,raw,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);require(n>0);view=view[n:]
        os.fchmod(fd,mode);os.fsync(fd)
    finally:os.close(fd)


def prepare(bootstrap,bootstrap_sha,application,application_sha,architecture,output):
    require(__debug__ and architecture in {'amd64','arm64'})
    first=public_binary(bootstrap,bootstrap_sha,architecture)
    second=public_binary(application,application_sha,architecture)
    output=Path(output)
    require(output.is_absolute() and str(output)==os.path.normpath(str(output)) and not os.path.lexists(output))
    for parent in output.parents:
        info=parent.lstat();require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
    output.mkdir(mode=0o755)
    manifest={'kind':'anv-reviewed-trusted-application-1','version':1,'architecture':architecture,
              'bootstrap':'/usr/local/libexec/anv-application-bootstrap','bootstrap_sha256':bootstrap_sha,
              'application':'/application','application_sha256':application_sha,
              'cwd':'/','profile':'guarded-env-application-1','network':'none','stdin':'none',
              'output':'discard','artifacts':'none','allowed_data_names':['APP_A','APP_B']}
    raw=json.dumps(manifest,separators=(',',':')).encode()
    digest=hashlib.sha256(raw).hexdigest()
    docker=("FROM scratch\nCOPY --chown=0:0 --chmod=0555 bootstrap /usr/local/libexec/anv-application-bootstrap\n"
            "COPY --chown=0:0 --chmod=0555 application /application\n"
            "LABEL org.anv.manifest.sha256="+digest+"\nENV "+PATH+"\nUSER 65534:65534\nWORKDIR /\n").encode()
    create(output/'bootstrap',first,0o555)
    create(output/'application',second,0o555)
    create(output/'application-manifest.json',raw,0o444)
    create(output/'Dockerfile',docker,0o444)
    return {'kind':'anv-trusted-application-context-1','manifest_sha256':digest,'bootstrap_sha256':bootstrap_sha,
            'application_sha256':application_sha,'architecture':architecture,
            'contains_selected_values_or_credentials':False,'image_built':False,'native_qualified':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ['bootstrap','bootstrap-sha','application','application-sha','architecture','output']:parser.add_argument('--'+name,required=True)
    args=parser.parse_args()
    result=prepare(args.bootstrap,args.bootstrap_sha,args.application,args.application_sha,args.architecture,args.output)
    print(json.dumps(result,separators=(',',':')))


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError):raise SystemExit('Trusted application context refused') from None
