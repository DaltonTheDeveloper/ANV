//go:build linux

package guard

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeParentDirectoryNoFollowAndReplacement(t *testing.T) {
	base := t.TempDir()
	name := "anv-work-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rel := "graph/volumes/" + name
	if os.MkdirAll(filepath.Join(base, rel), 0700) != nil {
		t.Fatal("fixture")
	}
	root, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	parent, e := custodyDirectory(root, rel)
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	want, e := readDirIdentity(parent)
	if e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e := parent.Read(b[:]); e == nil {
		t.Fatal("metadata handle readable")
	}
	if os.Rename(filepath.Join(base, rel), filepath.Join(base, rel+"-old")) != nil || os.Mkdir(filepath.Join(base, rel), 0700) != nil {
		t.Fatal("replacement fixture")
	}
	now, e := custodyDirectory(root, rel)
	if e != nil {
		t.Fatal(e)
	}
	defer now.Close()
	changed, e := readDirIdentity(now)
	if e != nil || changed == want {
		t.Fatal("replacement identity not detected")
	}
	still, e := readDirIdentity(parent)
	if e != nil || still != want {
		t.Fatal("held identity changed")
	}
	if os.Symlink("graph", filepath.Join(base, "alias")) != nil {
		t.Fatal("alias fixture")
	}
	for _, path := range []string{"alias/volumes/" + name, "../outside"} {
		if f, e := custodyDirectory(root, path); e == nil {
			f.Close()
			t.Fatal("directory alias/escape admitted")
		}
	}
	// A second close must not close a descriptor reused by the OS.
	fd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		t.Fatal(e)
	}
	l := &linuxKernelLifetime{pidfd: fd}
	l.close()
	other, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if int(other.Fd()) != fd {
		t.Fatal("descriptor-reuse fixture did not observe actual reuse")
	}
	l.close()
	if _, e := other.Stat(); e != nil {
		t.Fatal("repeated close touched reused descriptor")
	}
	if l.current(kernelIdentity{PID: os.Getpid(), Birth: "1"}) == nil {
		t.Fatal("closed native lifetime accepted")
	}
}
