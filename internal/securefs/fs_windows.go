package securefs

import (
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func privateDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, Err
	}
	// Protected DACL: only this owner, SYSTEM and local administrators. The latter
	// two are trusted OS administrators, not agent identities or broad users.
	sid := user.User.Sid.String()
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

func safeName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	for _, c := range strings.Split(name, "/") {
		if c == "" || c == "." || c == ".." || strings.TrimRight(c, ". ") != c {
			return false
		}
		base := strings.ToUpper(strings.SplitN(c, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" || len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
			return false
		}
	}
	return true
}

func OpenRootFile(r *os.Root, name string, flags int, perm os.FileMode) (*os.File, error) {
	if !safeName(name) || flags != os.O_RDONLY && flags != os.O_WRONLY|os.O_CREATE|os.O_EXCL {
		return nil, Err
	}
	parent, e := r.Open(".")
	if e != nil {
		return nil, Err
	}
	defer parent.Close()
	objectName, e := windows.NewNTUnicodeString(strings.ReplaceAll(name, "/", "\\"))
	if e != nil {
		return nil, Err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	access := uint32(windows.FILE_GENERIC_READ)
	disposition := uint32(windows.FILE_OPEN)
	options := uint32(windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	if flags != os.O_RDONLY {
		oa.SecurityDescriptor, e = privateDescriptor()
		if e != nil {
			return nil, Err
		}
		access = windows.FILE_GENERIC_WRITE | windows.READ_CONTROL
		disposition = windows.FILE_CREATE
		options |= windows.FILE_WRITE_THROUGH
	}
	// Metadata checks run on this exact handle, including write-only creates.
	access |= windows.FILE_READ_ATTRIBUTES | windows.FILE_READ_EA | windows.READ_CONTROL
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	e = windows.NtCreateFile(&handle, access, &oa, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition, options, 0, 0)
	runtime.KeepAlive(objectName)
	runtime.KeepAlive(oa.SecurityDescriptor)
	if e != nil {
		return nil, Err
	}
	f := os.NewFile(uintptr(handle), name)
	if f == nil {
		windows.CloseHandle(handle)
		return nil, Err
	}
	if !SingleLink(f) {
		f.Close()
		return nil, Err
	}
	return f, nil
}

func fileInfo(f *os.File) (windows.ByHandleFileInformation, bool) {
	var info windows.ByHandleFileInformation
	typeID, e := windows.GetFileType(windows.Handle(f.Fd()))
	if e != nil || typeID != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return info, false
	}
	return info, true
}

func SingleLink(f *os.File) bool {
	i, ok := fileInfo(f)
	return ok && i.NumberOfLinks == 1 && i.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0
}

func Private(f *os.File, dir bool) bool {
	i, ok := fileInfo(f)
	if !ok || (i.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return false
	}
	sd, e := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return false
	}
	owner, _, e := sd.Owner()
	user, ue := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil || ue != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return false
	}
	control, _, e := sd.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount == 0 {
		return false
	}
	ownerGrant := false
	for n := uint32(0); n < uint32(acl.AceCount); n++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, n, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(owner) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return false
		}
		if sid.Equals(owner) && ace.Mask != 0 {
			ownerGrant = true
		}
	}
	return ownerGrant
}

func MkdirPrivate(name string) error {
	sd, e := privateDescriptor()
	if e != nil {
		return Err
	}
	p, e := windows.UTF16PtrFromString(name)
	if e != nil {
		return Err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if windows.CreateDirectory(p, &sa) != nil {
		return Err
	}
	r, e := os.OpenRoot(name)
	if e != nil {
		return Err
	}
	defer r.Close()
	if !PrivateRoot(r) {
		return Err
	}
	return nil
}

// Windows exclusive creates use FILE_WRITE_THROUGH and callers FlushFileBuffers
// via File.Sync. Windows exposes no portable owner-accessible directory fsync;
// this does not claim POSIX directory durability or power-loss verification.
func SyncDirectory(r *os.Root) error { return nil }

// Native Windows runtime executable trust/setup belongs to the backend adapter.
// Existing Unix fixed-path Docker selection cannot silently become a Win fallback.
func TrustedExecutable(fi os.FileInfo) bool { return false }
