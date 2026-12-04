package securefs

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRejectsBroadAndUnprotectedDACL(t *testing.T) {
	for _, kind := range []string{"everyone", "unprotected"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if e := MkdirPrivate(dir); e != nil {
				t.Fatal(e)
			}
			r, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if !PrivateRoot(r) {
				t.Fatal("positive private control failed")
			}
			user, e := windows.GetCurrentProcessToken().GetTokenUser()
			if e != nil {
				t.Fatal(e)
			}
			sddl := "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;WD)"
			information := windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
			if kind == "unprotected" {
				sddl = "D:(A;;FA;;;" + user.User.Sid.String() + ")"
				information = windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION
			}
			sd, e := windows.SecurityDescriptorFromString(sddl)
			if e != nil {
				t.Fatal(e)
			}
			acl, _, e := sd.DACL()
			if e != nil {
				t.Fatal(e)
			}
			if e = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SECURITY_INFORMATION(information), nil, nil, acl, nil); e != nil {
				t.Fatal(e)
			}
			if PrivateRoot(r) {
				t.Fatal("unsafe DACL accepted")
			}
		})
	}
}

func TestWindowsReparseAndDevicePathsRefused(t *testing.T) {
	dir := t.TempDir()
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if e = os.WriteFile(outside, []byte("synthetic\n"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link.txt")
	if e = os.Symlink(outside, link); e != nil {
		t.Fatalf("native symlink prerequisite unavailable: %v", e)
	}
	for _, name := range []string{"link.txt", "../outside.txt", "C:/outside.txt", "file:stream", "NUL", "COM1.txt", "file.", "file "} {
		if f, e := OpenRootFile(r, name, os.O_RDONLY, 0); e == nil {
			f.Close()
			t.Fatalf("unsafe path accepted: %q", name)
		}
	}
}
