"""Provision a synthetic native macOS Homebrew fixture, never a user installation.

Explicitly creates and retains a disabled-login non-admin account and a fresh
offline custom prefix on a disposable acceptance runner. Does not repair/remove
existing accounts, installations or failed fixtures. Run only with the opt-in.
"""
import argparse
import ctypes
import grp
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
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
    assert set(context) == {'source_commit', 'files', 'account', 'cached_brew_commit', 'cache_hashes'}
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
            os.chown(base,uid,gid,follow_symlinks=False)
            for name in dirs+leaves:
                os.chown(Path(base)/name,uid,gid,follow_symlinks=False)
    os.chown(out,uid,gid)
    context = {'source_commit':source,'files':files,'account':account,
               'cached_brew_commit':brew_source,'cache_hashes':caches}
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
    main()
