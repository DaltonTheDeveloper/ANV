"""Native owner-side acceptance plumbing; never execute model-returned code.

Windows uses a no-reparse disk-file handle and nonblocking pipe observation.
Only fresh synthetic output objects receive private ACLs. Supplied provider and
worker inputs are left unchanged and remain subject to ANV's native checks.
"""
import ctypes
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import selectors
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
LIMIT = 1 << 20


def system():
    try:
        return {'Linux':'linux','Darwin':'darwin','Windows':'windows'}[platform.system()]
    except KeyError:
        raise ValueError('Native Linux/macOS/Windows owner required') from None


def plain_windows_path(name):
    path=PureWindowsPath(name)
    if not path.is_absolute() or len(path.drive)!=2 or path.drive[1]!=':' or not path.drive[0].isascii() or not path.drive[0].isalpha():
        raise ValueError('Plain local Windows drive path required')
    forbidden={'con','prn','aux','nul',*(f'com{i}' for i in range(1,10)),*(f'lpt{i}' for i in range(1,10))}
    for part in path.parts[1:]:
        if part in ('','.', '..') or part.endswith((' ','.')) or ':' in part or any(ord(c)<32 for c in part) or part.split('.')[0].lower() in forbidden:
            raise ValueError('Windows device, stream or ambiguous component refused')
    if str(path)!=str(name):
        raise ValueError('Canonical native Windows path required')
    return path


def reject_parent_aliases(path):
    if os.name=='nt':
        plain_windows_path(str(path))
        from ctypes import wintypes
        drive_type=ctypes.WinDLL('kernel32',use_last_error=True).GetDriveTypeW
        drive_type.argtypes=[wintypes.LPCWSTR];drive_type.restype=wintypes.UINT
        if drive_type(str(path.anchor))!=3:
            raise ValueError('Fixed local Windows drive required')
    for parent in path.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
            raise ValueError('Native real parent directories required')


def windows_file_admission(file_type, information_ok, attributes, links, error, *, public_tool=False):
    """Closed diagnostic facts; never include input paths or file contents.

    Only exact administrator-installed public tool paths may have multiple
    links. Private inputs/outputs retain their distinct single-link policy.
    """
    numbers=[file_type,error]+([attributes,links] if information_ok else [])
    if (type(information_ok) is not bool or type(public_tool) is not bool or
            any(type(value) is not int or not 0<=value<=0xffffffff for value in numbers)):
        raise ValueError('Native file observation refused')
    reason=('not-disk' if file_type!=1 else 'information-unavailable' if not information_ok else
            'reparse-point' if attributes&0x400 else 'directory' if attributes&0x10 else
            'no-links' if links<1 else 'multiple-private-links' if links!=1 and not public_tool else None)
    if reason:
        facts={'kind':'anv-native-file-refusal-1','role':'public-system-tool' if public_tool else 'private-single-link',
               'reason':reason,'file_type':file_type,'information_ok':information_ok,
               'attributes':attributes if information_ok else None,'links':links if information_ok else None,
               'win32_error':error}
        raise ValueError('Native file refused '+json.dumps(facts,separators=(',',':')))


def open_owned_file(path, *, write=False, exclusive=False):
    return _open_native_file(path,write=write,exclusive=exclusive)


def known_windows_public_tool(path, windows):
    candidate=plain_windows_path(str(path))
    windows=plain_windows_path(str(windows))
    known=[windows/'System32/WindowsPowerShell/v1.0/powershell.exe',
           PureWindowsPath(windows.anchor)/'Program Files/Git/cmd/git.exe']
    return str(candidate).casefold() in {str(value).casefold() for value in known}


def open_public_tool(path):
    """Read only a trusted tool, not a provider/worker input or output file.

    Windows' OS PowerShell can be a normal WinSxS hardlink. Multi-link admission
    is restricted to the exact system PowerShell/default system Git paths on a
    fixed local drive, with real no-reparse parent directories. Their installed
    OS/administrator provenance is a deployment assumption, not Authenticode or
    arbitrary executable attestation. A custom --git path keeps single-link.
    """
    public_tool=False
    if os.name=='nt':
        public_tool=known_windows_public_tool(path,windows_directory())
    return _open_native_file(path,public_tool=public_tool)


def _open_native_file(path, *, write=False, exclusive=False, public_tool=False):
    path=Path(path)
    if public_tool and (write or exclusive):
        raise ValueError('Public tool opening is read-only')
    if not path.is_absolute():
        raise ValueError('Absolute native file path required')
    reject_parent_aliases(path)
    if os.name!='nt':
        flags=os.O_RDWR if write else os.O_RDONLY
        if exclusive:flags|=os.O_CREAT|os.O_EXCL
        return os.open(path,flags|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    import msvcrt
    from ctypes import wintypes
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    kernel.CreateFileW.restype=wintypes.HANDLE
    kernel.GetFileType.argtypes=[wintypes.HANDLE];kernel.GetFileType.restype=wintypes.DWORD
    kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
    class FileInfo(ctypes.Structure):
        _fields_=[('attributes',wintypes.DWORD),('creation',wintypes.FILETIME),('access',wintypes.FILETIME),('write',wintypes.FILETIME),
                  ('volume',wintypes.DWORD),('size_hi',wintypes.DWORD),('size_lo',wintypes.DWORD),('links',wintypes.DWORD),('index_hi',wintypes.DWORD),('index_lo',wintypes.DWORD)]
    kernel.GetFileInformationByHandle.argtypes=[wintypes.HANDLE,ctypes.POINTER(FileInfo)]
    kernel.GetFileInformationByHandle.restype=wintypes.BOOL
    access=0x80000000|(0x40000000 if write else 0)
    handle=kernel.CreateFileW(str(path),access,0x1,None,1 if exclusive else 3,0x00200000|0x80,None)
    if handle==ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(),'Native acceptance file open refused')
    transferred=False
    try:
        info=FileInfo()
        file_type=int(kernel.GetFileType(handle))
        information_ok=bool(kernel.GetFileInformationByHandle(handle,ctypes.byref(info)))
        error=0 if information_ok else ctypes.get_last_error()
        windows_file_admission(file_type,information_ok,int(info.attributes),int(info.links),error,public_tool=public_tool)
        fd=msvcrt.open_osfhandle(int(handle),(os.O_RDWR if write else os.O_RDONLY)|os.O_BINARY|os.O_NOINHERIT)
        transferred=True
        return fd
    finally:
        if not transferred:kernel.CloseHandle(handle)


def _windows_pipe_ready(stream):
    """Return bounded available bytes or None for real broken-pipe EOF."""
    import msvcrt
    from ctypes import wintypes
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.PeekNamedPipe.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,ctypes.c_void_p,ctypes.POINTER(wintypes.DWORD),ctypes.c_void_p]
    kernel.PeekNamedPipe.restype=wintypes.BOOL
    available=wintypes.DWORD()
    if not kernel.PeekNamedPipe(msvcrt.get_osfhandle(stream.fileno()),None,0,None,ctypes.byref(available),None):
        error=ctypes.get_last_error()
        if error in (109,232):return None
        raise OSError(error,'Owned pipe observation refused')
    return available.value


def bounded_native_run(argv,env,timeout=210,limit=LIMIT):
    """Bounded dual EOF and wait, without selectable Windows-pipe assumptions.

    This owns only the exact trusted host command and its capture pipes. Timeout
    is a failure and never evidence of guest cleanup or arbitrary child-tree exit.
    """
    buffers={'stdout':bytearray(),'stderr':bytearray()}
    proc=subprocess.Popen(list(map(str,argv)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=env,close_fds=True,start_new_session=os.name!='nt')
    selector=None
    try:
        deadline=time.monotonic()+timeout
        streams={name:stream for name,stream in [('stdout',proc.stdout),('stderr',proc.stderr)]}
        if os.name!='nt':
            selector=selectors.DefaultSelector()
            for name,stream in streams.items():
                os.set_blocking(stream.fileno(),False);selector.register(stream,selectors.EVENT_READ,name)
        while streams:
            if time.monotonic()>=deadline:raise TimeoutError('Host command complete-EOF deadline')
            if os.name=='nt':
                ready=[]
                for name,stream in list(streams.items()):
                    count=_windows_pipe_ready(stream)
                    if count is None:del streams[name]
                    elif count:ready.append((name,stream,min(count,8192)))
                if not ready:
                    time.sleep(min(.01,max(0,deadline-time.monotonic())))
            else:
                ready=[(key.data,key.fileobj,8192) for key,_ in selector.select(min(.1,max(0,deadline-time.monotonic())))]
            for name,stream,count in ready:
                try:data=os.read(stream.fileno(),count)
                except BlockingIOError:continue
                if not data:
                    streams.pop(name,None)
                    if selector is not None:selector.unregister(stream)
                    continue
                buffers[name].extend(data)
                if sum(map(len,buffers.values()))>limit:raise ValueError('Host command capture bound')
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Host command final-wait deadline')
        status=proc.wait(timeout=remaining)
        if time.monotonic()>=deadline:raise TimeoutError('Host command final wait exceeded')
        return status,{name:bytes(raw) for name,raw in buffers.items()}
    finally:
        failed=sys.exc_info()[0] is not None
        errors=[]
        for operation in [lambda:proc.kill() if proc.poll() is None else None,lambda:proc.wait(timeout=10),
                          *([] if selector is None else [selector.close]),proc.stdout.close,proc.stderr.close]:
            try:operation()
            except BaseException as error:errors.append(error)
        if errors and not failed:raise errors[0]


def windows_directory():
    from ctypes import wintypes
    get_directory=ctypes.WinDLL('kernel32',use_last_error=True).GetWindowsDirectoryW
    get_directory.argtypes=[wintypes.LPWSTR,wintypes.UINT];get_directory.restype=wintypes.UINT
    buffer=ctypes.create_unicode_buffer(32768)
    count=get_directory(buffer,len(buffer))
    if not 0<count<len(buffer):raise ValueError('Native Windows directory unavailable')
    return Path(buffer.value)


def native_tools(git=None):
    if os.name=='nt':
        windows=windows_directory()
        powershell=windows/'System32/WindowsPowerShell/v1.0/powershell.exe'
        candidate=git or str(Path(windows.anchor)/'Program Files/Git/cmd/git.exe')
        tools={'git':Path(candidate).absolute(),'powershell':powershell}
    else:
        # Canonicalize trusted OS tools (e.g. Linux's standard /bin -> /usr/bin)
        # before applying the no-alias checks to their actual executable files.
        tools={'git':Path(git or '/usr/bin/git').resolve(strict=True),'bash':Path('/bin/bash').resolve(strict=True)}
    for path in tools.values():
        fd=open_public_tool(path)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('Native regular tool required')
        finally:os.close(fd)
    return tools


def native_env(output,tools):
    if os.name=='nt':
        windows=windows_directory()
        return {'PATH':os.pathsep.join([str(tools['git'].parent),str(windows/'System32'),str(tools['powershell'].parent)]),
                'SystemRoot':str(windows),'WINDIR':str(windows),'COMSPEC':str(windows/'System32/cmd.exe'),
                'HOME':str(output),'USERPROFILE':str(output),'TEMP':str(output),'TMP':str(output),
                'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_TERMINAL_PROMPT':'0'}
    return {'PATH':'/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(output),
            'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_TERMINAL_PROMPT':'0'}


def private_directory(path,tools):
    path=Path(path)
    reject_parent_aliases(path)
    path.mkdir(mode=0o700,exist_ok=False)
    if os.name=='nt':
        argv=[tools['powershell'],'-NoProfile','-NonInteractive','-File',ROOT/'harness/online_agent_owner_acl.ps1','-Target',path]
        code,streams=bounded_native_run(argv,native_env(path,tools),timeout=30)
        if code!=0 or streams['stdout'] or streams['stderr']:raise ValueError('Fresh native private directory refused')
    return path


def owner_observations(binary_raw):
    observed_system=system()
    process_arch=platform.machine().lower()
    arch={'x86_64':'amd64','amd64':'amd64','aarch64':'arm64','arm64':'arm64'}.get(process_arch)
    translated=False
    if observed_system=='windows':
        info=ctypes.create_string_buffer(64)
        get_info=ctypes.WinDLL('kernel32',use_last_error=True).GetNativeSystemInfo
        get_info.argtypes=[ctypes.c_void_p];get_info.restype=None
        get_info(ctypes.byref(info))
        arch={9:'amd64',12:'arm64'}.get(ctypes.c_ushort.from_buffer(info).value)
    if observed_system=='darwin':
        p=subprocess.run(['/usr/sbin/sysctl','-n','sysctl.proc_translated'],stdin=subprocess.DEVNULL,capture_output=True,
                         env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C'},close_fds=True,timeout=10)
        translated=p.returncode==0 and p.stdout.strip()==b'1'
    if arch not in ('amd64','arm64') or translated:raise ValueError('Native supported owner architecture required')
    validate_native_header(binary_raw,observed_system,arch)
    kernel=platform.release()
    profile='wsl2' if observed_system=='linux' and 'wsl2' in kernel.lower() else observed_system
    return {'system':observed_system,'architecture':arch,'kernel':kernel,'compatibility_profile':profile,
            'execution_method':'pending-native-cli-execution','translated':False,'binary_header_matches_native_owner':True,
            **owner_privilege()}


def validate_native_header(binary_raw,observed_system,arch):
    if arch not in ('amd64','arm64'):
        raise ValueError('Supported native architecture required')
    if observed_system=='windows':
        if binary_raw[:2]!=b'MZ' or len(binary_raw)<64:raise ValueError('Native PE executable required')
        offset=int.from_bytes(binary_raw[60:64],'little')
        if offset>len(binary_raw)-6 or binary_raw[offset:offset+4]!=b'PE\x00\x00' or int.from_bytes(binary_raw[offset+4:offset+6],'little')!={'amd64':0x8664,'arm64':0xaa64}[arch]:raise ValueError('Native PE architecture mismatch')
    elif observed_system=='darwin':
        if len(binary_raw)<16 or binary_raw[:4]!=b'\xcf\xfa\xed\xfe' or int.from_bytes(binary_raw[4:8],'little')!={'amd64':0x01000007,'arm64':0x0100000c}[arch] or int.from_bytes(binary_raw[12:16],'little')!=2:raise ValueError('Native thin Mach-O executable required')
    elif observed_system=='linux':
        if len(binary_raw)<20 or binary_raw[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(binary_raw[18:20],'little')!={'amd64':62,'arm64':183}[arch]:raise ValueError('Native ELF64 executable required')
    else:
        raise ValueError('Supported native owner system required')


def owner_privilege():
    if os.name!='nt':
        return {'uid':os.getuid(),'effective_uid':os.geteuid(),'elevated':os.geteuid()==0,
                'privilege_observation':'POSIX effective UID; no group-membership claim'}
    from ctypes import wintypes
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    security=ctypes.WinDLL('advapi32',use_last_error=True)
    kernel.GetCurrentProcess.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
    security.OpenProcessToken.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
    security.OpenProcessToken.restype=wintypes.BOOL
    security.GetTokenInformation.argtypes=[wintypes.HANDLE,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
    security.GetTokenInformation.restype=wintypes.BOOL
    token=wintypes.HANDLE()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(),0x8,ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(),'Owner token observation failed')
    try:
        elevation=wintypes.DWORD();size=wintypes.DWORD()
        if not security.GetTokenInformation(token,20,ctypes.byref(elevation),ctypes.sizeof(elevation),ctypes.byref(size)) or size.value!=ctypes.sizeof(elevation):
            raise OSError(ctypes.get_last_error(),'Owner token elevation unavailable')
        return {'elevated':bool(elevation.value),'privilege_observation':'Actual Windows process token elevation; no non-admin membership claim'}
    finally:
        if not kernel.CloseHandle(token):raise OSError(ctypes.get_last_error(),'Owner token close failed')
