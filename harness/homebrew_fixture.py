"""Provision a synthetic native macOS Homebrew fixture, never a user installation.

Explicitly stages checksum-locked public test-gem archives and an official core
source snapshot without executing fetched code, then creates and retains a disabled-login non-admin account and a fresh
offline custom prefix on a disposable acceptance runner. Does not repair/remove
existing accounts, installations or failed fixtures. Run only with the opt-in.
"""
import argparse
import ctypes
import gzip
import grp
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import pwd
import re
import secrets
import shutil
import stat
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
CACHE_LIMIT = 2 << 30
FILE_LIMIT = 64 << 20
ENTRY_LIMIT = 100000
PRIVILEGED = {'admin', 'staff', 'root', 'wheel', 'sudo'}
DARWIN_DIRECTORY_GROUPS = {'everyone': 12, 'localaccounts': 61}
# Explicit ordinary native roles observed on the disposable acceptance runners.
# Print-operator and this exact file-sharing role confer ordinary authority; they
# are not blanket non-admin/unknown-group exemptions or agent-isolation proof.
DARWIN_OPTIONAL_DIRECTORY_GROUPS = {'_lpoperator': 100, 'com.apple.sharepoint.group.1': 701}
SOURCE_FILES = ('harness/homebrew_fixture.py', 'harness/homebrew_package.py',
                'packaging/build_homebrew.py', 'LICENSE', 'THIRD_PARTY_NOTICES.md')
GEM_LIMIT = 16 << 20
GEM_TOTAL_LIMIT = 64 << 20
CORE_COMMIT = 'f2d9d6244ec2dd8a321ceafb794f1a0c8ed2a246'
CORE_ARCHIVE_SHA256 = 'e3c0054aa74bfa36f442b38eba7c0ed3da2b6155b885cb4952dfc38a7e3926df'
CORE_ARCHIVE_LIMIT = 16 << 20
CORE_TOTAL_LIMIT = 64 << 20
CORE_FILE_LIMIT = 4 << 20
CORE_ENTRY_LIMIT = 16000
CORE_PIN = {'commit':CORE_COMMIT,'archive_sha256':CORE_ARCHIVE_SHA256,
            'tree_sha256':'4b91463ff2034d956bc6c2608dab93b21e000b4e1e60b74da95543d5a5f2c6f5',
            'formula_names_sha256':'271bded5df636005c5a1e7b309c56829097d6b82058a5c4b90bb15ee7ba7e28f',
            'formula_count':8757,'entries':9508}


def checked_core_archive_entries(archive):
    prefix='homebrew-core-'+CORE_COMMIT
    entries,folded,total={},set(),0
    root_seen=False
    for member in archive:
        assert len(entries) < CORE_ENTRY_LIMIT and member.sparse is None
        name=member.name
        path=PurePosixPath(name)
        assert len(name)<=1024 and len(path.parts)<=16 and name.isascii() and not path.is_absolute() and str(path)==name
        assert all(re.fullmatch(r'[A-Za-z0-9_.@+-]{1,200}',part) and part not in ('.','..') for part in path.parts)
        assert path.parts[0]==prefix and member.mode & 0o7000==0
        if len(path.parts)==1:
            assert member.isdir() and not root_seen
            root_seen=True
            continue
        relative='/'.join(path.parts[1:])
        assert relative.casefold() not in folded, 'Duplicate/case-colliding official core path'
        folded.add(relative.casefold())
        assert member.isdir() or member.isreg() or member.issym(), 'Unsupported core source entry'
        assert 0 <= member.size <= CORE_FILE_LIMIT
        total+=member.size
        assert total <= CORE_TOTAL_LIMIT
        if not member.isreg():
            assert member.size==0
        entries[relative]=member
    assert root_seen and entries
    for relative,member in entries.items():
        for parent in PurePosixPath(relative).parents:
            if str(parent)!='.':
                assert str(parent) in entries and entries[str(parent)].isdir(), 'Core path has non-directory or missing ancestor'
        if member.issym():
            target=member.linkname
            assert target.isascii() and not PurePosixPath(target).is_absolute()
            normalized=posixpath.normpath(posixpath.join(posixpath.dirname(relative),target))
            assert normalized in entries and entries[normalized].isreg(), 'Core links require an inventoried internal regular-file target'
    return entries


def extract_core_source(archive_path,destination):
    raw,_=read_regular(archive_path,CORE_ARCHIVE_LIMIT)
    assert hashlib.sha256(raw).hexdigest()==CORE_ARCHIVE_SHA256, 'Pinned official core archive mismatch'
    # Bound all expanded bytes BEFORE tarfile can parse PAX/GNU metadata or
    # padding. Member payload sums alone do not bound a compressed tar stream.
    with gzip.GzipFile(fileobj=io.BytesIO(raw),mode='rb') as compressed:
        expanded=compressed.read(CORE_TOTAL_LIMIT+1)
    assert len(expanded)<=CORE_TOTAL_LIMIT, 'Expanded core tar exceeds bound'
    # Validate the complete bounded member graph and zero end framing before
    # writing. Never call tar.extract/all or execute source as root.
    with tarfile.open(fileobj=io.BytesIO(expanded),mode='r:') as archive:
        entries=checked_core_archive_entries(archive)
        assert len(expanded)%512==0 and len(expanded)-archive.offset>=1024 and not any(expanded[archive.offset:]), 'Invalid core tar end framing'
        def read_file(member):
            with archive.extractfile(member) as source:
                return source.read(CORE_FILE_LIMIT+1)
        return materialize_core_source(entries,read_file,destination)


def materialize_core_source(entries,read_file,destination):
    destination.mkdir(mode=0o755,exist_ok=False)
    for relative,member in sorted(entries.items(),key=lambda row:(len(PurePosixPath(row[0]).parts),row[0])):
        path=destination/relative
        if member.isdir():
            path.mkdir(mode=0o755,exist_ok=False)
        elif member.isreg():
            data=read_file(member)
            assert len(data)==member.size
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            with os.fdopen(fd,'wb') as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
                os.fchmod(output.fileno(),0o555 if member.mode & 0o111 else 0o444)
    for relative,member in entries.items():
        if member.issym():
            (destination/relative).symlink_to(member.linkname)
    for base,dirs,files in os.walk(destination,followlinks=False):
        os.chmod(base,0o555)
    metadata=core_source_metadata(destination)
    assert metadata==CORE_PIN, 'Official core source tree differs from immutable pin'
    return metadata


def copy_pinned_cached_core(source,listing,destination):
    prefix='homebrew-core-'+CORE_COMMIT
    members,contents,total=[],{},0
    root=tarfile.TarInfo(prefix)
    root.type,root.mode=tarfile.DIRTYPE,0o755
    members.append(root)
    directories={prefix}
    for record in listing.rstrip(b'\0').split(b'\0'):
        header,separator,raw_name=record.partition(b'\t')
        assert separator
        mode,kind,digest=header.decode('ascii','strict').split(' ')
        assert kind=='blob' and mode in ['100644','100755','120000'] and re.fullmatch(r'[0-9a-f]{40}',digest)
        name=raw_name.decode('ascii','strict')
        path=PurePosixPath(name)
        assert len(name)<=1024 and len(path.parts)<=16 and name==str(path) and not path.is_absolute()
        assert all(re.fullmatch(r'[A-Za-z0-9_.@+-]{1,200}',part) and part not in ('.','..') for part in path.parts)
        for parent in reversed(path.parents):
            assert stat.S_ISDIR((source/parent).lstat().st_mode), 'Cached core has a symlink/non-directory ancestor'
            relative=prefix if str(parent)=='.' else prefix+'/'+str(parent)
            if relative not in directories:
                member=tarfile.TarInfo(relative)
                member.type,member.mode=tarfile.DIRTYPE,0o755
                members.append(member)
                directories.add(relative)
        member=tarfile.TarInfo(prefix+'/'+name)
        if mode=='120000':
            assert (source/name).is_symlink()
            data=os.fsencode((source/name).readlink())
            member.type,member.mode,member.linkname=tarfile.SYMTYPE,0o777,os.fsdecode(data)
        else:
            data=read_regular(source/name,CORE_FILE_LIMIT)[0]
            member.mode,member.size=(0o755 if mode=='100755' else 0o644),len(data)
            contents[member.name]=data
            total+=len(data)
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==digest
        members.append(member)
        assert len(members)<=CORE_ENTRY_LIMIT
        assert total<=CORE_TOTAL_LIMIT
    return materialize_core_source(checked_core_archive_entries(members),lambda member:contents[member.name],destination)


def fetch_pinned_core_source(archive_path,destination):
    assert not os.path.lexists(archive_path) and not os.path.lexists(destination)
    connection=http.client.HTTPSConnection('codeload.github.com',443,timeout=15,context=ssl.create_default_context())
    deadline=time.monotonic()+120
    try:
        connection.request('GET','/Homebrew/homebrew-core/tar.gz/'+CORE_COMMIT,headers={'User-Agent':'ANV-native-fixture/1'})
        response=connection.getresponse()
        assert response.status==200 and response.getheader('Content-Encoding') in (None,'identity')
        length=response.getheader('Content-Length')
        assert length is None or re.fullmatch(r'[0-9]{1,10}',length) and 0 < int(length)<=CORE_ARCHIVE_LIMIT
        fd=os.open(archive_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        digest,count=hashlib.sha256(),0
        with os.fdopen(fd,'wb') as output:
            while True:
                assert time.monotonic()<deadline
                data=response.read(min(65536,CORE_ARCHIVE_LIMIT+1-count))
                if not data:
                    break
                count+=len(data)
                assert count<=CORE_ARCHIVE_LIMIT
                digest.update(data)
                output.write(data)
            assert count>0 and (length is None or count==int(length)) and digest.hexdigest()==CORE_ARCHIVE_SHA256
            output.flush()
            os.fsync(output.fileno())
            os.fchmod(output.fileno(),0o444)
    finally:
        connection.close()
    return extract_core_source(archive_path,destination)


def core_source_metadata(source):
    rows=inventory(source)
    assert 1 <= len(rows) < CORE_ENTRY_LIMIT
    names=sorted(PurePosixPath(name).stem for name,row in rows.items()
                 if name.startswith('Formula/') and name.endswith('.rb') and row[0] in ('file','link'))
    assert names and len(names)==len(set(names))
    assert sum(row[2] for row in rows.values() if row[0]=='file') <= CORE_TOTAL_LIMIT
    digest=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return {'commit':CORE_COMMIT,'archive_sha256':CORE_ARCHIVE_SHA256,
            'tree_sha256':digest(rows),'formula_names_sha256':digest(names),
            'formula_count':len(names),'entries':len(rows)}


def verify_core_source(source):
    assert source.name=='core-source' and source==source.resolve(strict=True)
    parent=source.parent.lstat()
    assert stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and parent.st_mode & 0o022==0
    for base,dirs,files in os.walk(source,followlinks=False):
        for path in [Path(base),*(Path(base)/name for name in dirs+files)]:
            s=path.lstat()
            assert s.st_uid==0
            assert stat.S_ISLNK(s.st_mode) or s.st_mode & 0o222==0
    assert core_source_metadata(source)==CORE_PIN


def check_core_registration(context,prefix):
    value=context['core_source']
    assert set(value)=={'pin','source_identity','parent_identity','link_identity','method','cached_observation'}
    assert value['pin']==CORE_PIN and prefix==ROOT.parent/'prefix'
    assert value['method'] in ['COPIED_PINNED_CACHED_CORE_TREE','FETCHED_PINNED_OFFICIAL_CORE_ARCHIVE']
    observation=value['cached_observation']
    assert set(observation)=={'present','layout_qualified','revision','tracked_bytes_verified','reused'}
    assert all(type(observation[key]) is bool for key in ['present','layout_qualified','tracked_bytes_verified','reused'])
    assert observation['revision'] is None or re.fullmatch(r'[0-9a-f]{40}',observation['revision'])
    assert observation['reused']==(value['method']=='COPIED_PINNED_CACHED_CORE_TREE')
    if observation['reused']:
        assert observation['present'] and observation['layout_qualified'] and observation['tracked_bytes_verified'] and observation['revision']==CORE_COMMIT
    source=ROOT.parent/'core-source'
    s=source.lstat()
    assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode & 0o222==0
    assert [s.st_dev,s.st_ino]==value['source_identity']
    # This is a checked locator, not an immutable namespace or a continuous
    # race barrier against the fixture UID. Never use it for privileged writes.
    parent=prefix/'Library/Taps/homebrew'
    p=parent.lstat()
    assert stat.S_ISDIR(p.st_mode) and p.st_uid==0 and p.st_mode & 0o222==0
    assert [p.st_dev,p.st_ino]==value['parent_identity']
    link=parent/'homebrew-core'
    l=link.lstat()
    assert stat.S_ISLNK(l.st_mode) and l.st_uid==0 and [l.st_dev,l.st_ino]==value['link_identity']
    assert link.readlink()==source
    return value


def core_git_args(source):
    return ['/usr/bin/git','--no-optional-locks','--no-replace-objects','-c','safe.directory='+str(source),
            '-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-C',source]


def pinned_core_cache_listing(source,run):
    git=core_git_args(source)
    revision=run([*git,'rev-parse','HEAD']).decode().strip()
    assert re.fullmatch(r'[0-9a-f]{40}',revision)
    if revision!=CORE_COMMIT:
        return revision,None
    # Never use git status/diff here: worktree comparisons can execute local
    # clean filters before root has verified raw cached bytes.
    return revision,run([*git,'ls-tree','-r','-z','--full-tree',CORE_COMMIT],log_content=False)


def checked_gem_constraint(version, constraint):
    def numbers(raw):
        assert re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,8}){0,3}',raw), 'Unsupported locked gem version/constraint'
        return tuple(int(part) for part in raw.split('.'))
    actual=numbers(version)
    for term in constraint.split(', '):
        match=re.fullmatch(r'(~>|>=|<=|!=|>|<|=)? ?([0-9.]+)',term)
        assert match, 'Unsupported gem dependency constraint'
        expected=numbers(match[2])
        width=max(len(actual),len(expected))
        a=actual+(0,)*(width-len(actual))
        b=expected+(0,)*(width-len(expected))
        operator=match[1] or '='
        if operator=='~>':
            upper=list(expected[:-1] if len(expected)>1 else expected)
            upper[-1]+=1
            u=tuple(upper)+(0,)*(width-len(upper))
            allowed=b<=a<u
        else:
            allowed={'=':a==b,'!=':a!=b,'>':a>b,'<':a<b,'>=':a>=b,'<=':a<=b}[operator]
        assert allowed, 'Locked formula-test dependency violates its constraint'


def formula_test_gem_closure(gemfile, lock):
    """Read the supported declarative lock syntax, never evaluate Ruby as root."""
    assert len(gemfile) <= 16384 and len(lock) <= 1 << 20
    assert 'HOMEBREW_USE_RUBY_FROM_PATH' not in os.environ, 'Cached Homebrew Ruby selector must be absent'
    # The current Intel Homebrew pin has this exact Ruby-version-only branch.
    # Neither its condition nor any Ruby is evaluated by the privileged parser;
    # the fixed fixture environments never set HOMEBREW_USE_RUBY_FROM_PATH.
    version_branch=('if ENV.fetch("HOMEBREW_USE_RUBY_FROM_PATH", "").empty?\n'
                    '  ruby "~> 4.0.0"\nelse\n  ruby ">= 4.0.0"\nend')
    text=gemfile.decode('utf-8','strict')
    branch=re.compile(r'(?m)^'+re.escape(version_branch)+r'(?=\n|$)')
    branch_count=len(branch.findall(text))
    assert branch_count <= 1
    text=branch.sub('ruby "~> 4.0.0"',text)
    roots, group, sources, rubies, saw_test = set(), None, 0, 0, False
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'source "https://rubygems.org"':
            assert group is None
            sources += 1
        elif re.fullmatch(r'ruby ">= [0-9]+\.[0-9]+\.[0-9]+"',line) or branch_count==1 and line=='ruby "~> 4.0.0"':
            assert group is None
            rubies += 1
        elif match := re.fullmatch(r'group (:[a-z_]+(?:, :[a-z_]+)*), optional: true do',line):
            assert group is None
            group=match[1].split(', ')
            saw_test |= ':formula_test' in group
        elif line == 'end':
            assert group is not None
            group=None
        elif match := re.fullmatch(r'gem "([a-zA-Z0-9_-]{1,80})"(?:, require: false)?',line):
            if group is None or ':formula_test' in group:
                assert match[1] not in roots
                roots.add(match[1])
        else:
            raise AssertionError('Unsupported declarative Homebrew Gemfile')
    assert group is None and sources == rubies == 1 and saw_test and 1 <= len(roots) <= 16
    sections, section, specs, checksums, current = [], None, {}, {}, None
    remote_count=0
    for line in lock.decode('utf-8','strict').splitlines():
        assert len(line) <= 1024
        if not line:
            continue
        if not line.startswith(' '):
            assert line in ['GEM','PLATFORMS','DEPENDENCIES','CHECKSUMS','RUBY VERSION','BUNDLED WITH'] and line not in sections
            section=line
            sections.append(line)
            continue
        if section == 'GEM':
            if line == '  remote: https://rubygems.org/':
                remote_count += 1
            elif line == '  specs:':
                pass
            elif match := re.fullmatch(r'    ([a-zA-Z0-9_-]{1,80}) \(([0-9][A-Za-z0-9_.-]{0,95})\)',line):
                current=(match[1],match[2])
                assert current not in specs
                specs[current]={}
            elif match := re.fullmatch(r'      ([a-zA-Z0-9_-]{1,80})(?: \(([^()]+)\))?',line):
                assert current in specs
                assert match[1] not in specs[current]
                specs[current][match[1]]=match[2] or '>= 0'
            else:
                raise AssertionError('Unsupported Homebrew locked gem source/specification')
        elif section == 'CHECKSUMS':
            match=re.fullmatch(r'  ([a-zA-Z0-9_-]{1,80}) \(([0-9][A-Za-z0-9_.-]{0,95})\) sha256=([0-9a-f]{64})',line)
            assert match
            key=(match[1],match[2])
            assert key not in checksums
            checksums[key]=match[3]
        else:
            assert section in ['PLATFORMS','DEPENDENCIES','RUBY VERSION','BUNDLED WITH']
    assert remote_count == 1 and sections == ['GEM','PLATFORMS','DEPENDENCIES','CHECKSUMS','RUBY VERSION','BUNDLED WITH']
    selected, pending = {}, set(roots)
    while pending:
        name=pending.pop()
        if name in selected:
            continue
        candidates=[key for key in specs if key[0]==name]
        assert len(candidates)==1, 'Ambiguous/missing locked formula-test gem'
        key=candidates[0]
        assert key in checksums
        selected[name]={'name':name,'version':key[1],'sha256':checksums[key]}
        assert len(selected) <= 16, 'Formula-test gem closure exceeds bound'
        pending.update(specs[key].keys()-selected.keys())
    for item in selected.values():
        checked_gem_constraint(item['version'],'>= 0')
        for dependency,constraint in specs[(item['name'],item['version'])].items():
            checked_gem_constraint(selected[dependency]['version'],constraint)
    return sorted(roots), [selected[name] for name in sorted(selected)]


def checked_gem_manifest(value):
    assert set(value)=={'version','homebrew_commit','gemfile_sha256','lock_sha256','roots','archives'}
    assert type(value['version']) is int and value['version']==1
    assert re.fullmatch(r'[0-9a-f]{40}',value['homebrew_commit'])
    assert all(re.fullmatch(r'[0-9a-f]{64}',value[key]) for key in ['gemfile_sha256','lock_sha256'])
    roots=value['roots']
    assert type(roots) is list and roots==sorted(set(roots)) and 1 <= len(roots) <= 16
    assert all(type(name) is str and re.fullmatch(r'[a-zA-Z0-9_-]{1,80}',name) for name in roots)
    archives=value['archives']
    assert type(archives) is list and 1 <= len(archives) <= 16
    names=[]
    for item in archives:
        assert set(item)=={'name','version','sha256'}
        assert re.fullmatch(r'[a-zA-Z0-9_-]{1,80}',item['name'])
        assert re.fullmatch(r'[0-9][A-Za-z0-9_.-]{0,95}',item['version'])
        assert re.fullmatch(r'[0-9a-f]{64}',item['sha256'])
        names.append(item['name'])
    assert names==sorted(set(names)) and set(roots)<=set(names)
    return value


def fetch_public_gem_archives(manifest, destination):
    """Fetch opaque checksum-pinned data only; no gem unpacking/install/eval."""
    checked_gem_manifest(manifest)
    assert destination.is_dir() and not destination.is_symlink() and not list(destination.iterdir())
    deadline=time.monotonic()+120
    total=0
    for item in manifest['archives']:
        filename=item['name']+'-'+item['version']+'.gem'
        connection=http.client.HTTPSConnection('rubygems.org',443,timeout=15,context=ssl.create_default_context())
        try:
            assert time.monotonic() < deadline
            connection.request('GET','/downloads/'+filename,headers={'User-Agent':'ANV-native-fixture/1','Accept':'application/octet-stream'})
            response=connection.getresponse()
            assert response.status==200 and response.getheader('Content-Encoding') in (None,'identity'), 'No redirects or encoded public gem responses'
            length=response.getheader('Content-Length')
            if length is not None:
                assert re.fullmatch(r'[0-9]{1,10}',length) and 0 < int(length) <= GEM_LIMIT
            fd=os.open(destination/filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            digest=hashlib.sha256()
            count=0
            with os.fdopen(fd,'wb') as output:
                while True:
                    assert time.monotonic() < deadline
                    data=response.read(min(65536,GEM_LIMIT+1-count))
                    if not data:
                        break
                    count += len(data)
                    total += len(data)
                    assert count <= GEM_LIMIT and total <= GEM_TOTAL_LIMIT
                    digest.update(data)
                    output.write(data)
                assert count > 0 and (length is None or count==int(length)) and digest.hexdigest()==item['sha256'], 'Public gem checksum/size mismatch'
                output.flush()
                os.fsync(output.fileno())
                os.fchmod(output.fileno(),0o444)
        finally:
            connection.close()
    destination.chmod(0o555)
    return {'classification':'FETCHED_PUBLIC_CHECKSUM_LOCKED_GEMS_ONLY','count':len(manifest['archives']),'bytes':total}


def read_staged_gem_archive(context,item):
    filename=item['name']+'-'+item['version']+'.gem'
    path=ROOT.parent/'gem-archives'/filename
    s=path.lstat()
    assert s.st_uid==0 and s.st_mode & 0o222==0
    assert [s.st_dev,s.st_ino,s.st_size]==context['formula_test_gem_identities']['archives'][filename]
    raw=read_regular(path,GEM_LIMIT)[0]
    assert hashlib.sha256(raw).hexdigest()==item['sha256']
    return raw


def checked_bundle_mapping(mapping,gem_home,gem_cache,archives):
    assert set(mapping)=={'bundle_path','app_cache','bundler_version','cache_files'}
    assert mapping['bundle_path']==str(gem_home) and mapping['app_cache']==str(gem_cache)
    assert gem_cache==gem_home/'cache'
    assert type(mapping['bundler_version']) is str and re.fullmatch(r'4\.[0-9]+\.[0-9]+',mapping['bundler_version'])
    files=mapping['cache_files']
    assert type(files) is list and len(files)<=128
    assert all(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+-[0-9][A-Za-z0-9_.-]*\.gem',name) for name in files)
    assert files==sorted(set(files))
    assert {item['name']+'-'+item['version']+'.gem' for item in archives}<=set(files)
    return mapping


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_regular(path, limit=FILE_LIMIT):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        assert stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_size <= limit
        data = bytearray()
        while len(data) <= limit:
            part = os.read(fd, min(65536, limit+1-len(data)))
            if not part:
                break
            data.extend(part)
        b = os.fstat(fd)
        assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns) == (
                b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
        assert len(data) == a.st_size
        return bytes(data), stat.S_IMODE(a.st_mode)
    finally:
        os.close(fd)


def inventory(root):
    """Closed regular/internal-link cache snapshot; no external links/hardlinks."""
    assert root.is_dir() and not root.is_symlink()
    root = root.resolve(strict=True)
    rows, total = {}, 0
    for base, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs+files):
            path = Path(base)/name
            relative = str(path.relative_to(root))
            s = path.lstat()
            assert len(rows) < ENTRY_LIMIT and not s.st_mode & 0o6000
            if stat.S_ISLNK(s.st_mode):
                target = path.readlink()
                assert not target.is_absolute()
                assert path.resolve(strict=True).is_relative_to(root)
                rows[relative] = ['link', str(target)]
            elif stat.S_ISDIR(s.st_mode):
                rows[relative] = ['directory', stat.S_IMODE(s.st_mode)]
            else:
                raw, mode = read_regular(path)
                total += len(raw)
                assert total <= CACHE_LIMIT
                rows[relative] = ['file', mode, len(raw), hashlib.sha256(raw).hexdigest()]
    return rows


def copy_cache(source, destination, merge_existing=False):
    before = inventory(source)
    assert not destination.is_symlink()
    if destination.exists():
        assert merge_existing
        existing = inventory(destination)
        assert all(name in before and before[name] == row for name,row in existing.items()), 'Tracked cache entries must match exactly'
        for name,row in sorted(before.items(),key=lambda item:(len(Path(item[0]).parts),item[0])):
            if name in existing:
                continue  # Never overwrite any tracked source byte/link/mode.
            path = destination/name
            if row[0] == 'directory':
                path.mkdir(mode=row[1])
            elif row[0] == 'link':
                path.symlink_to(row[1])
            else:
                raw,mode = read_regular(source/name)
                assert ['file',mode,len(raw),hashlib.sha256(raw).hexdigest()] == row
                fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
                try:
                    view = memoryview(raw)
                    while view:
                        count = os.write(fd,view)
                        assert count > 0
                        view = view[count:]
                finally:
                    os.close(fd)
                path.chmod(mode)
    else:
        shutil.copytree(source, destination, symlinks=True)
    assert inventory(source) == before == inventory(destination)
    return hashlib.sha256(json.dumps(before, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def directory_group_records(groups, primary=None, primary_name=None):
    """Record bounded name/GID facts; these observations grant no membership.

    Keep this independent of checked_directory_groups so a refused membership
    retains its actual native name instead of requiring a guessed allowlist.
    """
    if not isinstance(groups,list) or not 1 <= len(groups) <= 16 or any(type(g) is not int or not 0 <= g <= 0xffffffff for g in groups):
        return [{'status':'invalid-native-group-list'}]
    records=[]
    for gid in groups:
        row={'gid':gid,'status':'unresolved'}
        try:
            value=grp.getgrgid(gid)
            name=value.gr_name
            if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name):
                row['status']='unqualified-name'
            else:
                row['name']=name
                reverse=grp.getgrnam(name)
                row['roundtrip_gid']=reverse.gr_gid
                row['status']='matched' if value.gr_gid==gid==reverse.gr_gid and reverse.gr_name==name else 'mismatched'
                row['in_existing_directory_policy']=((DARWIN_DIRECTORY_GROUPS | DARWIN_OPTIONAL_DIRECTORY_GROUPS).get(name)==gid or gid==primary and name==primary_name)
        except (KeyError,OSError):
            pass
        records.append(row)
    return records


def checked_directory_groups(groups, primary, primary_name):
    """Qualify only the new local account's fixed native group memberships.

    These memberships confer ordinary group authority; they are not the kernel
    supplementary list modified by setgroups. Unknown memberships still refuse.
    """
    assert type(primary) is int and 20000 <= primary < 50000
    assert isinstance(primary_name,str) and re.fullmatch(r'anvbrew[0-9a-f]{12}',primary_name)
    assert isinstance(groups, list) and 1 <= len(groups) <= 16
    assert all(type(gid) is int and 0 <= gid <= 0xffffffff for gid in groups)
    assert len(groups) == len(set(groups)) and primary in groups
    by_name=grp.getgrnam(primary_name)
    by_id=grp.getgrgid(primary)
    assert by_name.gr_gid==primary and by_id.gr_name==primary_name
    assert set(by_name.gr_mem)==set(by_id.gr_mem)=={primary_name}, 'Fresh private group must contain only its fixture user'
    roles = {primary_name:primary}
    for name, expected in DARWIN_DIRECTORY_GROUPS.items():
        by_name = grp.getgrnam(name)
        by_id = grp.getgrgid(expected)
        assert by_name.gr_gid == expected and by_id.gr_name == name
        roles[name] = expected
    for name, expected in DARWIN_OPTIONAL_DIRECTORY_GROUPS.items():
        if expected not in groups:
            continue
        by_name = grp.getgrnam(name)
        by_id = grp.getgrgid(expected)
        assert by_name.gr_gid == expected and by_id.gr_name == name
        roles[name] = expected
    assert set(groups) <= set(roles.values()), 'Unqualified native directory group membership'
    for name in PRIVILEGED:
        try:
            privileged = grp.getgrnam(name).gr_gid
        except KeyError:
            continue
        assert privileged not in groups, 'Privileged directory group membership refused'
    return {'directory_groups': sorted(groups), 'directory_group_roles': roles}


def check_fresh_group_listing(raw, name, gid):
    """Check the ordinary local-record snapshot; this is not atomic reservation."""
    assert isinstance(name,str) and re.fullmatch(r'anvbrew[0-9a-f]{12}',name)
    assert type(gid) is int and 20000 <= gid < 50000
    for line in raw.decode('utf-8','strict').splitlines():
        if not line.strip():
            continue
        fields=line.split()
        assert len(fields) in (1,2) and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',fields[0]), 'Unqualified local group record listing'
        assert fields[0]!=name, 'Fresh group name required'
        if len(fields)==2:
            assert re.fullmatch(r'-?[0-9]+',fields[1])
            value=int(fields[1])
            assert -(1<<31) <= value <= 0xffffffff
            assert value & 0xffffffff != gid, 'Fresh GID required'


def check_private_group_record(raw, name, gid, identity):
    assert isinstance(identity,str) and re.fullmatch(r'[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}',identity)
    fields={}
    for line in raw.decode('utf-8','strict').splitlines():
        key,separator,value=line.partition(': ')
        assert separator and key not in fields
        fields[key]=value
    assert fields=={'GeneratedUID':identity,'GroupMembership':name,'PrimaryGroupID':str(gid)}, 'Fresh private group record changed'
    return {'name':name,'gid':gid,'generated_uid':identity}


def darwin_kernel_groups():
    """Use the public legacy getgroups symbol, never DARWIN_EXTSN lookup.

    Darwin's extended libc symbol queries directory memberships and is not an
    oracle for setgroups. The legacy ABI is int(int,gid_t*) with unsigned32 gid_t.
    Unsupported symbol/ABI/count changes fail closed; there is no fallback.
    """
    assert ctypes.sizeof(ctypes.c_uint32) == ctypes.sizeof(ctypes.c_int) == 4
    library = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    getgroups = library.getgroups
    getgroups.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32)]
    getgroups.restype = ctypes.c_int
    count = getgroups(0, None)
    assert type(count) is int and 0 <= count <= 16, 'Unqualified native kernel group count'
    storage = (ctypes.c_uint32 * max(1, count))()
    actual = getgroups(count, storage)
    assert actual == count, 'Native kernel group list changed'
    groups = [int(storage[i]) for i in range(count)]
    assert len(groups) == len(set(groups)), 'Duplicate native kernel group IDs refused'
    return groups


def require_unprivileged():
    assert os.getuid() == os.geteuid() != 0
    assert os.getgid() == os.getegid()
    native = darwin_kernel_groups() if platform.system() == 'Darwin' else os.getgroups()
    groups = set(native) | {os.getgid()}
    for name in PRIVILEGED:
        try:
            group = grp.getgrnam(name)
        except KeyError:
            continue
        assert group.gr_gid not in groups, 'Dedicated non-admin fixture user required'
    return {'uid': os.getuid(), 'gid': os.getgid(), 'groups': sorted(groups),
            'kernel_supplementary_groups': sorted(native)}


def sudo_listing_denied(code, stdout, stderr, user):
    """Recognize only a root listing's explicit no-entitlement receipt.

    Native sudo versions can report a successful listing (0) even when that
    listing says the selected user has no permission. This is separate from the
    dropped user's actual privileged command attempt, which must still fail.
    """
    if type(code) is not int or code not in (0,1) or stderr != b'' or not re.fullmatch(r'anvbrew[0-9a-f]{12}',user):
        return False
    try:
        text=stdout.decode('utf-8','strict')
    except (AttributeError,UnicodeDecodeError):
        return False
    return re.fullmatch(r'User '+re.escape(user)+r' is not allowed to run sudo on [^\r\n]+\.\n',text) is not None


def load_context(path):
    """Root-staged synthetic inputs, never authority for an agent or real vault."""
    path = Path(path)
    assert path == ROOT/'FIXTURE_CONTEXT.json'
    s = path.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o222 == 0
    context = json.loads(read_regular(path, 16384)[0])
    assert set(context) == {'source_commit', 'files', 'account', 'cached_brew_commit', 'cache_hashes','formula_test_gems','formula_test_gem_identities','core_source'}
    assert re.fullmatch('[0-9a-f]{40}', context['source_commit'])
    assert set(context['files']) == set(SOURCE_FILES)
    for name, expected in context['files'].items():
        file = ROOT/name
        s = file.lstat()
        assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o222 == 0
        assert hashlib.sha256(read_regular(file)[0]).hexdigest() == expected
    actual = require_unprivileged()
    assert actual['uid'] == context['account']['uid'] and actual['gid'] == context['account']['gid']
    assert actual['groups'] == [actual['gid']], 'No inherited supplementary groups'
    assert actual['kernel_supplementary_groups'] == [actual['gid']], 'Exact kernel group drop required'
    assert set(context['account']['primary_group'])=={'name','gid','generated_uid'}
    assert re.fullmatch(r'[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}',context['account']['primary_group']['generated_uid'])
    assert context['account']['primary_group']['name']==context['account']['name']
    assert context['account']['primary_group']['gid']==actual['gid']
    qualified = checked_directory_groups(context['account']['directory_groups'], actual['gid'], context['account']['primary_group']['name'])
    assert qualified['directory_group_roles'] == context['account']['directory_group_roles']
    manifest=checked_gem_manifest(context['formula_test_gems'])
    assert manifest['homebrew_commit']==context['cached_brew_commit']
    gemfile=read_regular(ROOT.parent/'prefix/Library/Homebrew/Gemfile',16384)[0]
    lock=read_regular(ROOT.parent/'prefix/Library/Homebrew/Gemfile.lock',1<<20)[0]
    assert hashlib.sha256(gemfile).hexdigest()==manifest['gemfile_sha256']
    assert hashlib.sha256(lock).hexdigest()==manifest['lock_sha256']
    roots,archives=formula_test_gem_closure(gemfile,lock)
    assert (roots,archives)==(manifest['roots'],manifest['archives'])
    identities=context['formula_test_gem_identities']
    assert set(identities)=={'inputs','archives'} and set(identities['inputs'])=={'Gemfile','Gemfile.lock'}
    for name in identities['inputs']:
        s=(ROOT.parent/'prefix/Library/Homebrew'/name).lstat()
        assert [s.st_dev,s.st_ino,s.st_size]==identities['inputs'][name]
    archive_root=ROOT.parent/'gem-archives'
    s=archive_root.lstat()
    assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode & 0o222==0
    assert {p.name for p in archive_root.iterdir()}=={item['name']+'-'+item['version']+'.gem' for item in archives}
    assert set(identities['archives'])=={p.name for p in archive_root.iterdir()}
    for item in archives:
        read_staged_gem_archive(context,item)
    verify_core_source(ROOT.parent/'core-source')
    check_core_registration(context,ROOT.parent/'prefix')
    return context


def main():
    if not __debug__:
        raise RuntimeError('Optimized validation refused')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native_directory')
    parser.add_argument('output')
    parser.add_argument('--provision-local-user', required=True, action='store_true')
    args = parser.parse_args()
    assert platform.system() == 'Darwin' and os.getuid() == os.geteuid() == 0
    os.umask(0o022)  # All staged data is public synthetic acceptance input.
    arch = {'x86_64':'amd64', 'arm64':'arm64'}[platform.machine().lower()]
    native = Path(args.native_directory).resolve(strict=True)
    out = Path(args.output).resolve()
    assert not out.is_relative_to(ROOT) and not os.path.lexists(out)
    out.mkdir(mode=0o755)
    fixture = Path(tempfile.mkdtemp(prefix='anv-brew-native-', dir='/private/tmp')).resolve()
    os.chmod(fixture, 0o755)  # Root-owned parent, never writable by the test user.
    setup_log = out/'setup-commands.jsonl'
    setup_log.touch(mode=0o644, exist_ok=False)
    fixed_env = {'PATH':'/usr/bin:/bin:/usr/sbin:/sbin', 'HOME':str(fixture), 'LC_ALL':'C',
                 'GIT_CONFIG_NOSYSTEM':'1', 'GIT_CONFIG_GLOBAL':'/dev/null',
                 'GIT_TERMINAL_PROMPT':'0'}
    def run(argv, expected=0, combine=False, log_content=True, git_config=None, sudo_list_user=None):
        command_env = fixed_env.copy()
        if git_config is not None:
            assert git_config == fixture/'git-clone.config' and not git_config.is_symlink()
            command_env['GIT_CONFIG_GLOBAL'] = str(git_config)
        p = subprocess.run([str(x) for x in argv], cwd=fixture, env=command_env,
                           stdin=subprocess.DEVNULL, close_fds=True, capture_output=True, timeout=180)
        assert len(p.stdout) <= 1 << 20 and len(p.stderr) <= 1 << 20
        with setup_log.open('a') as stream:
            row = {'argv':[str(x) for x in argv], 'exit_code':p.returncode,
                   'stderr':p.stderr.decode()}
            if git_config is not None:
                row['fixture_git_config_sha256'] = sha(git_config)
            if log_content:
                row['stdout'] = p.stdout.decode()
            else:
                row['stdout_sha256'] = hashlib.sha256(p.stdout).hexdigest()
                row['stdout_bytes'] = len(p.stdout)
            stream.write(json.dumps(row)+'\n')
            stream.flush()
            os.fsync(stream.fileno())
        if sudo_list_user is not None:
            assert [str(x) for x in argv] == ['/usr/bin/sudo','-n','-l','-U',sudo_list_user]
            assert sudo_listing_denied(p.returncode,p.stdout,p.stderr,sudo_list_user), 'No sudo entitlement required'
        else:
            assert p.returncode == expected, 'Fixture provisioning failed; state retained'
        return p.stdout+p.stderr if combine else p.stdout
    git = ['/usr/bin/git', '-c', 'safe.directory='+str(ROOT)]
    source = run([*git, '-C', ROOT, 'rev-parse', 'HEAD']).decode().strip()
    assert re.fullmatch('[0-9a-f]{40}',source)
    assert not run([*git, '-C', ROOT, 'status', '--porcelain'])
    report_raw, _ = read_regular(native/'native-core.json', 1 << 20)
    report = json.loads(report_raw)
    assert report['source_commit'] == source and report['target'] == 'darwin/'+arch
    assert report['two_clean_native_builds_identical'] is True
    staged = fixture/'source'
    staged.mkdir(mode=0o755)
    files = {}
    for name in SOURCE_FILES:
        raw, _ = read_regular(ROOT/name)
        assert raw == run([*git,'-C',ROOT,'show',source+':'+name],log_content=False), 'Exact staged source blob required'
        path = staged/name
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o444)
        files[name] = hashlib.sha256(raw).hexdigest()
    inputs = fixture/'native'
    inputs.mkdir(mode=0o755)
    (inputs/'native-core.json').write_bytes(report_raw)
    (inputs/'native-core.json').chmod(0o444)
    expected = report['candidate_sha256']
    assert re.fullmatch('[0-9a-f]{64}', expected)
    for name in ['anv', f'build-a/anv-darwin-{arch}', f'build-b/anv-darwin-{arch}',
                 'build-a/SOURCE_COMMIT', 'build-b/SOURCE_COMMIT']:
        raw, _ = read_regular(native/name)
        if name.endswith('SOURCE_COMMIT'):
            assert raw.decode().strip() == source
        else:
            assert hashlib.sha256(raw).hexdigest() == expected
        path = inputs/name
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o444 if name.endswith('SOURCE_COMMIT') else 0o555)
    assert run([*git,'-C',ROOT,'rev-parse','HEAD']).decode().strip() == source
    assert not run([*git,'-C',ROOT,'status','--porcelain'])
    cached = Path('/opt/homebrew' if arch == 'arm64' else '/usr/local/Homebrew')
    assert cached.is_dir() and not cached.is_symlink()
    brew_source = run(['/usr/bin/git','-c','safe.directory='+str(cached),'-C',cached,'rev-parse','HEAD']).decode().strip()
    assert re.fullmatch('[0-9a-f]{40}',brew_source)
    prefix = fixture/'prefix'
    # file:// plus --no-local copies objects; no shared objects, alternates or hooks.
    from homebrew_package import PROFILE
    setup_tmp = fixture/'tmp'
    setup_tmp.mkdir(mode=0o700)
    # file:// upload-pack does not inherit the caller's -c safe.directory.
    # A fresh root-private fixture config pins only the cached repo and its Git
    # directory for this command; original global/system configuration stays intact.
    clone_config = fixture/'git-clone.config'
    clone_config.write_text('[safe]\n\tdirectory = '+str(cached)+'\n\tdirectory = '+str(cached/'.git')+'\n')
    clone_config.chmod(0o600)
    run(['/usr/bin/sandbox-exec','-D','ANV_TMP='+str(setup_tmp),'-p',PROFILE,
         '/usr/bin/git','-c','safe.directory='+str(cached),'-c','core.hooksPath=/dev/null','-c','protocol.file.allow=always',
         'clone','--no-local','--no-hardlinks','--quiet',cached.as_uri(),prefix],git_config=clone_config)
    assert not (prefix/'.git/objects/info/alternates').exists()
    assert run(['/usr/bin/git','-C',prefix,'rev-parse','HEAD']).decode().strip() == brew_source
    assert sha(prefix/'bin/brew') == sha(cached/'bin/brew')
    caches = {}
    for name in ['portable-ruby', 'bundle']:
        src = cached/'Library/Homebrew/vendor'/name
        dest = prefix/'Library/Homebrew/vendor'/name
        caches[name] = copy_cache(src,dest,merge_existing=(name == 'bundle'))
    # Keep the original installation/cache completely outside the test account.
    assert inventory(prefix/'Library/Homebrew/vendor/portable-ruby')
    assert not run(['/usr/bin/git','-C',prefix,'status','--porcelain'])
    gem_inputs=[]
    for name,limit in [('Gemfile',16384),('Gemfile.lock',1<<20)]:
        raw=read_regular(prefix/'Library/Homebrew'/name,limit)[0]
        assert raw==run(['/usr/bin/git','-c','safe.directory='+str(cached),'-C',cached,
                        'show',brew_source+':Library/Homebrew/'+name],log_content=False)
        gem_inputs.append(raw)
    roots,archives=formula_test_gem_closure(*gem_inputs)
    gem_manifest={'version':1,'homebrew_commit':brew_source,'gemfile_sha256':hashlib.sha256(gem_inputs[0]).hexdigest(),
                  'lock_sha256':hashlib.sha256(gem_inputs[1]).hexdigest(),'roots':roots,'archives':archives}
    checked_gem_manifest(gem_manifest)
    manifest_path=fixture/'gem-fetch.json'
    manifest_path.write_text(json.dumps(gem_manifest,sort_keys=True)+'\n')
    manifest_path.chmod(0o444)
    gem_archives=fixture/'gem-archives'
    gem_archives.mkdir(mode=0o755)
    # A bounded child fetches opaque public data only. No newly fetched code is
    # unpacked/evaluated before the existing unprivileged outer sandbox below.
    run([sys.executable,'-I',staged/'harness/homebrew_fixture.py','--fetch-public-gems',manifest_path,gem_archives])
    gem_identities={'inputs':{},'archives':{}}
    for name in ['Gemfile','Gemfile.lock']:
        s=(prefix/'Library/Homebrew'/name).lstat()
        gem_identities['inputs'][name]=[s.st_dev,s.st_ino,s.st_size]
    for item in archives:
        filename=item['name']+'-'+item['version']+'.gem'
        path=gem_archives/filename
        assert hashlib.sha256(read_regular(path,GEM_LIMIT)[0]).hexdigest()==item['sha256']
        s=path.lstat()
        gem_identities['archives'][filename]=[s.st_dev,s.st_ino,s.st_size]
    # Formula.names is also used by normal uninstall diagnostics in no-API
    # mode. Inspect the original cache first without optional Git index writes;
    # only the exact pinned, blob-verified source is eligible for reuse. No Git
    # worktree cleanliness command may execute cache-controlled filters as root.
    cached_core=cached/'Library/Taps/homebrew/homebrew-core'
    observation={'present':os.path.lexists(cached_core),'revision':None,'tracked_bytes_verified':False,'reused':False}
    core_root=fixture/'core-source'
    eligible=(cached_core.is_dir() and not cached_core.is_symlink() and
              cached_core==cached_core.resolve(strict=True) and os.path.lexists(cached_core/'.git'))
    observation['layout_qualified']=eligible
    if eligible:
        observation['revision'],listing=pinned_core_cache_listing(cached_core,run)
        if listing is not None:
            copy_pinned_cached_core(cached_core,listing,core_root)
            assert run([*core_git_args(cached_core),'rev-parse','HEAD']).decode().strip()==CORE_COMMIT
            observation['tracked_bytes_verified']=True
            observation['reused']=True
    if not observation['reused']:
        run([sys.executable,'-I',staged/'harness/homebrew_fixture.py','--prepare-core-source',fixture/'official-core.tar.gz',core_root])
    verify_core_source(core_root)
    tap_root=prefix/'Library/Taps'
    tap_root.mkdir(mode=0o755,exist_ok=True)
    assert not tap_root.is_symlink()
    core_parent=tap_root/'homebrew'
    core_parent.mkdir(mode=0o755,exist_ok=False)
    core_link=core_parent/'homebrew-core'
    core_link.symlink_to(core_root)
    core_parent.chmod(0o555)
    native_id=lambda path:[path.lstat().st_dev,path.lstat().st_ino]
    core_context={'pin':CORE_PIN,'source_identity':native_id(core_root),'parent_identity':native_id(core_parent),
                  'link_identity':native_id(core_link),'cached_observation':observation,
                  'method':'COPIED_PINNED_CACHED_CORE_TREE' if observation['reused'] else 'FETCHED_PINNED_OFFICIAL_CORE_ARCHIVE'}
    user = 'anvbrew'+secrets.token_hex(6)
    try:
        pwd.getpwnam(user)
    except KeyError:
        pass
    else:
        raise AssertionError('Fresh account required')
    uid = secrets.randbelow(30000)+20000
    try:
        pwd.getpwuid(uid)
    except KeyError:
        pass
    else:
        raise AssertionError('Fresh UID required')
    gid = uid
    # A distinct group is needed: Homebrew treats the shared staff role as
    # privileged even when it has no sudo entitlement. Do not bypass that check.
    try:
        grp.getgrnam(user)
    except KeyError:
        pass
    else:
        raise AssertionError('Fresh group name required')
    try:
        grp.getgrgid(gid)
    except KeyError:
        pass
    else:
        raise AssertionError('Fresh GID required')
    check_fresh_group_listing(run(['/usr/bin/dscl','.','-list','/Groups','PrimaryGroupID'],log_content=False),user,gid)
    group_identity=str(uuid.uuid4()).upper()
    home = fixture/'home'
    home.mkdir(mode=0o700)
    account = {'name':user, 'uid':uid, 'gid':gid, 'home':str(home),
               'primary_group':{'name':user,'gid':gid,'generated_uid':group_identity}}
    pending = {'classification':'PENDING_SYNTHETIC_NATIVE_HOMEBREW_SETUP', 'source_commit':source,
               'fixture':str(fixture),'account':account,'full_product_completion':False}
    (out/'setup-pending.json').write_text(json.dumps(pending,indent=2)+'\n')
    group_record='/Groups/'+user
    run(['/usr/bin/dscl','.','-create',group_record])
    for key,value in [('PrimaryGroupID',str(gid)),('GeneratedUID',group_identity),('GroupMembership',user)]:
        run(['/usr/bin/dscl','.','-create',group_record,key,value])
    observed=run(['/usr/bin/dscl','.','-read',group_record,'GeneratedUID','GroupMembership','PrimaryGroupID'])
    assert check_private_group_record(observed,user,gid,group_identity)==account['primary_group']
    record = '/Users/'+user
    run(['/usr/bin/dscl','.','-create',record])
    for key, value in [('UniqueID',str(uid)),('PrimaryGroupID',str(gid)),
                       ('NFSHomeDirectory',str(home)),('UserShell','/usr/bin/false'),
                       ('IsHidden','1'),('AuthenticationAuthority',';DisabledUser;')]:
        run(['/usr/bin/dscl','.','-create',record,key,value])
    p = pwd.getpwnam(user)
    assert (p.pw_uid,p.pw_gid,p.pw_dir,p.pw_shell) == (uid,gid,str(home),'/usr/bin/false')
    groups = os.getgrouplist(user,gid)
    # Preserve the actual directory result even when an unknown membership
    # refuses. It is not an observation of the process's kernel group list.
    account['directory_groups'] = groups
    account['directory_group_records'] = directory_group_records(groups,gid,user)
    (out/'setup-pending.json').write_text(json.dumps(pending,indent=2)+'\n')
    account.update(checked_directory_groups(groups,gid,user))
    (out/'setup-pending.json').write_text(json.dumps(pending,indent=2)+'\n')
    denied = run(['/usr/bin/sudo','-n','-l','-U',user],combine=True,sudo_list_user=user).decode()
    assert re.fullmatch(r'User '+re.escape(user)+r' is not allowed to run sudo on [^\r\n]+\.\n',denied), 'No sudo entitlement required'
    for directory in [prefix,home]:
        for base, dirs, leaves in os.walk(directory,followlinks=False):
            # Never traverse or perform privileged writes through the locator.
            # It remains a checked root-owned namespace, not user-owned input.
            for name in list(dirs):
                path=Path(base)/name
                if path==core_parent:
                    assert native_id(path)==core_context['parent_identity'] and path.lstat().st_uid==0
                    dirs.remove(name)
            os.chown(base,uid,gid,follow_symlinks=False)
            for name in dirs+leaves:
                os.chown(Path(base)/name,uid,gid,follow_symlinks=False)
    os.chown(out,uid,gid)
    context = {'source_commit':source,'files':files,'account':account,
               'cached_brew_commit':brew_source,'cache_hashes':caches,'formula_test_gems':gem_manifest,
               'formula_test_gem_identities':gem_identities,'core_source':core_context}
    context_path = staged/'FIXTURE_CONTEXT.json'
    context_path.write_text(json.dumps(context,indent=2)+'\n')
    context_path.chmod(0o444)
    child_env = {'PATH':str(prefix/'bin')+':/usr/bin:/bin:/usr/sbin:/sbin', 'HOME':str(home),
                 'USER':user,'LOGNAME':user,'SHELL':'/usr/bin/false','LC_ALL':'C'}
    # Irreversible privilege drop before running the unchanged policy controls.
    os.setgroups([gid])
    os.setgid(gid)
    os.setuid(uid)
    os.umask(0o022)  # Public synthetic receipts; HOME/cache/tmp remain explicit0700.
    dropped = require_unprivileged()
    assert dropped['kernel_supplementary_groups'] == [gid], 'Exact kernel group drop required'
    os.chdir(home)
    null = os.open('/dev/null',os.O_RDONLY)
    try:
        os.dup2(null,0)
    finally:
        if null != 0:
            os.close(null)
    os.closerange(3,os.sysconf('SC_OPEN_MAX'))
    os.execve(sys.executable,[sys.executable,str(staged/'harness/homebrew_package.py'),
              str(inputs),str(out),'--install-fixture','--custom-prefix',str(prefix),
              '--fixture-context',str(context_path),'--existing-output'],child_env)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Optimized validation refused')
    assert 'HOMEBREW_USE_RUBY_FROM_PATH' not in os.environ, 'Cached Homebrew Ruby selector must be absent'
    if sys.argv[1:2]==['--prepare-core-source']:
        assert platform.system()=='Darwin' and os.getuid()==os.geteuid()==0 and len(sys.argv)==4
        archive_path,destination=Path(sys.argv[2]),Path(sys.argv[3])
        assert archive_path==ROOT.parent/'official-core.tar.gz' and destination==ROOT.parent/'core-source'
        s=ROOT.parent.lstat()
        assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode & 0o022==0
        print(json.dumps(fetch_pinned_core_source(archive_path,destination),sort_keys=True))
    elif sys.argv[1:2]==['--fetch-public-gems']:
        assert __debug__ and platform.system()=='Darwin' and os.getuid()==os.geteuid()==0 and len(sys.argv)==4
        manifest_path=Path(sys.argv[2])
        destination=Path(sys.argv[3])
        assert manifest_path==manifest_path.resolve(strict=True) and destination==manifest_path.parent/'gem-archives'
        for path in [manifest_path,destination]:
            s=path.lstat()
            assert s.st_uid==0 and s.st_mode & 0o022==0
        manifest=json.loads(read_regular(manifest_path,16384)[0])
        print(json.dumps(fetch_public_gem_archives(manifest,destination),sort_keys=True))
    else:
        main()
