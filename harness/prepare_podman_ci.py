"""Hosted administrator prerequisite; never called by the ANV product.

Some hosted images mark the installed public seccomp JSON world-writable.
Verify its exact installed-package contents before hardening that fixed file.
This is an installed package-manifest consistency check, not a package signature
or full-host attestation. No policy bytes are replaced and no project is read.
"""
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess

if not __debug__:
    raise RuntimeError('Optimized Python cannot prepare the controlled service fixture')
if os.geteuid() != 0:
    raise RuntimeError('Explicit hosted fixture administrator required')

policy = pathlib.Path('/usr/share/containers/seccomp.json')
owner = subprocess.check_output(['/usr/bin/dpkg-query','-S',str(policy)],text=True).strip()
package, name = owner.rsplit(': ',1)
assert name == str(policy) and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?',package)
manifest = pathlib.Path('/var/lib/dpkg/info')/(package+'.md5sums')
for directory in [manifest.parent,*manifest.parents]:
    info = directory.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0
with os.fdopen(os.open(manifest,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as f:
    info = os.fstat(f.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0 and info.st_nlink == 1
    entries = f.read(4*1024*1024)
expected = [line.split()[0] for line in entries.decode().splitlines() if len(line.split()) == 2 and line.split()[1] == str(policy).lstrip('/')]
assert len(expected) == 1 and re.fullmatch(r'[a-f0-9]{32}',expected[0])
# Hosted images can also chmod this public package directory0777. Its parent
# namespace must already be protected; harden only the fixed root-owned inode.
namespace_changes = []
for directory in reversed(list(policy.parent.parents)):
    info = directory.lstat()
    metadata = {'path':str(directory),'uid':info.st_uid,'mode':oct(stat.S_IMODE(info.st_mode)),'type':stat.S_IFMT(info.st_mode)}
    print('ANV_CI_POLICY_NAMESPACE='+json.dumps(metadata,separators=(',',':')),flush=True)
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0, metadata
    if info.st_mode & 0o022:
        # Only the fixed public policy's root-owned ancestors, top-down. No
        # contents/ownership change, recursive permission change or user path.
        fd = os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            actual = os.fstat(fd)
            assert (actual.st_dev,actual.st_ino,actual.st_uid)==(info.st_dev,info.st_ino,0)
            os.fchmod(fd,stat.S_IMODE(actual.st_mode) & ~0o022); os.fsync(fd)
        finally:
            os.close(fd)
        namespace_changes.append(metadata)
directory_fd = os.open(policy.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
    directory_info = os.fstat(directory_fd)
    assert stat.S_ISDIR(directory_info.st_mode) and directory_info.st_uid == 0
    directory_mode = stat.S_IMODE(directory_info.st_mode) & ~0o022
    os.fchmod(directory_fd,directory_mode)
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
with os.fdopen(os.open(policy,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),'rb') as f:
    info = os.fstat(f.fileno())
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
    data = f.read(2*1024*1024+1)
    assert len(data) <= 2*1024*1024 and hashlib.md5(data,usedforsecurity=False).hexdigest() == expected[0], 'installed seccomp policy differs from protected package manifest'
    json.loads(data)
    old_mode = stat.S_IMODE(info.st_mode)
    os.fchmod(f.fileno(),0o644)
    os.fsync(f.fileno())
    after = os.fstat(f.fileno())
    assert (after.st_dev,after.st_ino,after.st_uid,after.st_nlink) == (info.st_dev,info.st_ino,0,1) and stat.S_IMODE(after.st_mode) == 0o644
print('ANV_CI_POLICY_PREREQUISITE='+json.dumps({'path':str(policy),'package':package,'manifest_consistency_verified':True,'source_sha256':hashlib.sha256(data).hexdigest(),'namespace_mode_changes':namespace_changes,'directory_old_mode':oct(stat.S_IMODE(directory_info.st_mode)),'directory_mode':oct(directory_mode),'old_mode':oct(old_mode),'mode':'0o644','product_performs_this_change':False},separators=(',',':')))
