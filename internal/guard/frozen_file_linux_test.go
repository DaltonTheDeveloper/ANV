//go:build linux

package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFrozenNativePathMetadataAndAliasRefusals(t *testing.T) {
	base := t.TempDir()
	if os.Mkdir(filepath.Join(base, "dir"), 0700) != nil {
		t.Fatal("directory control")
	}
	name := filepath.Join(base, "dir", "file.txt")
	if e := os.WriteFile(name, []byte("synthetic\n"), 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	f, meta, e := nativeFrozenCandidate(root, "dir/file.txt")
	if e != nil {
		t.Fatal("actual native no-follow control", e)
	}
	defer f.Close()
	if meta.Size != 10 || meta.Links != 1 || nativeFrozenCurrent(root, "dir/file.txt", f, meta) != nil {
		t.Fatal("metadata binding")
	}
	var one [1]byte
	if _, e := f.Read(one[:]); e == nil {
		t.Fatal("O_PATH candidate allowed contents read")
	}
	if os.Symlink("dir", filepath.Join(base, "alias")) != nil || os.Symlink("file.txt", filepath.Join(base, "dir", "leaf")) != nil {
		t.Fatal("alias controls")
	}
	for _, relative := range []string{"alias/file.txt", "dir/leaf", "dir", "../outside", "/absolute"} {
		if bad, _, e := nativeFrozenCandidate(root, relative); e == nil {
			bad.Close()
			t.Fatal("alias/foreign/type accepted", relative)
		}
	}
	if e := os.Link(name, filepath.Join(base, "hard.txt")); e != nil {
		t.Fatal(e)
	}
	if bad, _, e := nativeFrozenCandidate(root, "hard.txt"); e == nil {
		bad.Close()
		t.Fatal("hardlink accepted")
	}
	if nativeFrozenCurrent(root, "dir/file.txt", f, meta) == nil {
		t.Fatal("changed held inode link count accepted")
	}
	os.Remove(filepath.Join(base, "hard.txt"))
	if os.WriteFile(name, []byte("changed synthetic bytes\n"), 0600) != nil {
		t.Fatal("changed file control")
	}
	if nativeFrozenCurrent(root, "dir/file.txt", f, meta) == nil {
		t.Fatal("changed metadata accepted")
	}
}
