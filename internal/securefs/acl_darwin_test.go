package securefs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDarwinACLOverridesModeRefused(t *testing.T) {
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
		t.Fatal("private positive control failed")
	}
	f, e := r.Open(".")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if inspectACL("/nonexistent/anv-ACL-query", f) {
		t.Fatal("failed ACL query permitted access")
	}
	if b, e := exec.Command("/bin/chmod", "+a", "everyone allow read,write,execute", dir).CombinedOutput(); e != nil {
		t.Fatalf("ACL control failed: %s %v", b, e)
	}
	t.Cleanup(func() { exec.Command("/bin/chmod", "-N", dir).Run() })
	fi, e := r.Stat(".")
	if e != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("ACL control did not retain private mode bits")
	}
	if PrivateRoot(r) {
		t.Fatal("extended ACL allowed access despite mode 0700")
	}
}

func TestDarwinFileACLDespiteMode0600Refused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if e := MkdirPrivate(dir); e != nil {
		t.Fatal(e)
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	f, e := OpenRootFile(r, "synthetic.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	name := filepath.Join(dir, "synthetic.bin")
	if b, e := exec.Command("/bin/chmod", "+a", "everyone allow read,write", name).CombinedOutput(); e != nil {
		t.Fatalf("file ACL control: %s %v", b, e)
	}
	f, e = OpenRootFile(r, "synthetic.bin", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("ACL control did not retain mode0600")
	}
	if Private(f, false) {
		t.Fatal("file ACL grant accepted")
	}
}
