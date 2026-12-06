"""Copy a bounded approved public npm cache as raw integrity-checked data.

No archive extraction, Node/npm invocation or package code executes here.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import urllib.request

LOCK_LIMIT=65536
PACKAGE_LIMIT=8<<20
TOTAL_LIMIT=32<<20
COUNT_LIMIT=16
NAME=r'(?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}'
VERSION=r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?'


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate cache key')
        result[key]=value
    return result


def regular_bytes(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        first=os.fstat(fd)
        if not stat.S_ISREG(first.st_mode) or first.st_nlink!=1 or not 1<=first.st_size<=limit:
            raise ValueError('Bounded ordinary public input required')
        data=bytearray()
        while len(data)<=limit:
            part=os.read(fd,min(65536,limit+1-len(data)))
            if not part:break
            data.extend(part)
        fields=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if fields(first)!=fields(os.fstat(fd)) or len(data)!=first.st_size:
            raise ValueError('Public input changed')
        return bytes(data)
    finally:os.close(fd)


def approved(raw):
    if not isinstance(raw,bytes) or not 1<=len(raw)<=LOCK_LIMIT:raise ValueError('Bounded approved npm lock required')
    value=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(value,dict) or set(value)!={'kind','node_base','packages'} or value['kind']!='anv-approved-public-npm-cache-1':
        raise ValueError('Exact approved npm cache kind required')
    if not isinstance(value['node_base'],str) or not re.fullmatch(r'node:22-bookworm-slim@sha256:[0-9a-f]{64}',value['node_base']):
        raise ValueError('Pinned official Node tooling image required')
    rows=value['packages']
    if not isinstance(rows,list) or not 1<=len(rows)<=COUNT_LIMIT:raise ValueError('Bounded approved package list required')
    seen=set()
    for row in rows:
        if not isinstance(row,dict) or set(row)!={'name','version','url','integrity'}:raise ValueError('Exact package pin required')
        name,version=row['name'],row['version']
        if not isinstance(name,str) or not re.fullmatch(NAME,name) or not isinstance(version,str) or len(version)>64 or not re.fullmatch(VERSION,version):
            raise ValueError('Canonical package identity required')
        expected='https://registry.npmjs.org/'+name+'/-/'+name.rsplit('/',1)[-1]+'-'+version+'.tgz'
        if row['url']!=expected or not isinstance(row['integrity'],str) or not row['integrity'].startswith('sha512-'):
            raise ValueError('Exact public registry URL and SHA512 required')
        try:digest=base64.b64decode(row['integrity'][7:],validate=True)
        except ValueError:raise ValueError('Canonical SHA512 required') from None
        if len(digest)!=64 or base64.b64encode(digest).decode()!=row['integrity'][7:]:raise ValueError('Canonical SHA512 required')
        identity=(name,version)
        if identity in seen:raise ValueError('Duplicate approved package')
        seen.add(identity)
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('Public package redirect refused')


def fetch_package(row,deadline):
    # Owner acquisition only: no configured proxy, credentials, npm config or auth.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    if time.monotonic()>=deadline:raise ValueError('Public cache acquisition deadline exceeded')
    with opener.open(row['url'],timeout=15) as response:
        if response.status!=200 or response.geturl()!=row['url']:raise ValueError('Exact public package response required')
        data=bytearray()
        while len(data)<=PACKAGE_LIMIT:
            if time.monotonic()>=deadline:raise ValueError('Public cache acquisition deadline exceeded')
            part=response.read(min(65536,PACKAGE_LIMIT+1-len(data)))
            if not part:break
            data.extend(part)
    if not 1<=len(data)<=PACKAGE_LIMIT:raise ValueError('Public package bound exceeded')
    return bytes(data)


def prepare_cache(lock_path,output,archives=None,fetch=False):
    if not __debug__:raise ValueError('Optimized public cache validation refused')
    if (archives is None)==(not fetch):raise ValueError('Choose explicit npm archives or owner fetch')
    lock_raw=regular_bytes(lock_path,LOCK_LIMIT)
    lock=approved(lock_raw)
    output=Path(output)
    output.mkdir(mode=0o755)
    manifest=[]
    total=0
    deadline=time.monotonic()+120
    for row in lock['packages']:
        digest=base64.b64decode(row['integrity'][7:],validate=True)
        filename=digest.hex()+'.tgz'
        data=fetch_package(row,deadline) if fetch else regular_bytes(Path(archives)/filename,PACKAGE_LIMIT)
        total+=len(data)
        if total>TOTAL_LIMIT or hashlib.sha512(data).digest()!=digest:raise ValueError('Approved npm archive integrity/bound refused')
        path=output/filename
        # Identical content may intentionally have two approved identities.
        if os.path.lexists(path):
            if regular_bytes(path,PACKAGE_LIMIT)!=data:raise ValueError('Cache content collision')
        else:
            with path.open('xb') as stream:stream.write(data)
            path.chmod(0o444)
        manifest.append(dict(row,file=filename,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
    return {'kind':'anv-immutable-public-npm-cache-1','node_base':lock['node_base'],'approved_lock_sha256':hashlib.sha256(lock_raw).hexdigest(),
            'packages':manifest,'archive_bytes':total,'max_packages':COUNT_LIMIT,
            'max_archive_bytes':PACKAGE_LIMIT,'max_total_archive_bytes':TOTAL_LIMIT}
