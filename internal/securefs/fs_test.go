package securefs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateCreateAndNoFollow(t *testing.T) {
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
		t.Fatal("new directory is not private")
	}
	f, e := OpenRootFile(r, "synthetic.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if !Private(f, false) {
		t.Fatal("new file is not private")
	}
	if _, e = f.Write([]byte("synthetic-private-data")); e != nil {
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = SyncDirectory(r); e != nil {
		t.Fatal(e)
	}
	if f, e = OpenRootFile(r, "synthetic.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); e == nil {
		f.Close()
		t.Fatal("overwrite allowed")
	}
	f, e = OpenRootFile(r, "synthetic.bin", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if !SingleLink(f) || !Private(f, false) {
		t.Fatal("private read failed")
	}
	f.Close()
	if e = os.Link(filepath.Join(dir, "synthetic.bin"), filepath.Join(dir, "linked.bin")); e != nil {
		t.Fatal(e)
	}
	if f, e = OpenRootFile(r, "linked.bin", os.O_RDONLY, 0); e == nil {
		f.Close()
		t.Fatal("hardlink accepted")
	}
}
