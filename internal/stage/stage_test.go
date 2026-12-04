package stage

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, string, string) {
	t.Helper()
	d := t.TempDir()
	src := filepath.Join(d, "source")
	mod := filepath.Join(d, "modified")
	os.Mkdir(src, 0700)
	os.Mkdir(mod, 0700)
	os.WriteFile(filepath.Join(src, "hello.txt"), []byte("before\n"), 0600)
	os.WriteFile(filepath.Join(mod, "hello.txt"), []byte("after\n"), 0600)
	return src, mod, filepath.Join(d, "snapshot")
}
func TestPatchRoundTrip(t *testing.T) {
	src, mod, dst := fixture(t)
	hash, e := Create(src, dst, []string{"hello.txt"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.Chmod(dst, 0700) })
	patch, e := Export(dst, mod, hash)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(patch), "-before\n+after\n") {
		t.Fatal("missing diff")
	}
	tool, e := exec.LookPath("patch")
	if e != nil {
		t.Fatal("patch tool required for interoperability check")
	}
	c := exec.Command(tool, "-f", "-F", "0", "-p1")
	c.Dir = src
	c.Stdin = bytes.NewReader(patch)
	if b, e := c.CombinedOutput(); e != nil {
		t.Fatalf("patch rejected: %s", b)
	}
	b, _ := os.ReadFile(filepath.Join(src, "hello.txt"))
	if string(b) != "after\n" {
		t.Fatal("patch did not apply")
	}
	if _, e = Export(dst, mod, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong digest accepted")
	}
	os.Chmod(filepath.Join(dst, "hello.txt"), 0600)
	os.WriteFile(filepath.Join(dst, "hello.txt"), []byte("tampered\n"), 0600)
	if _, e = Export(dst, mod, hash); e == nil {
		t.Fatal("snapshot edit accepted")
	}
}
func TestBadSelections(t *testing.T) {
	for _, p := range []string{"../escape", "/absolute", ".git/config", ".env", "a/../hello.txt", "a//hello.txt", "a b", "ANV-MANIFEST.json"} {
		t.Run(p, func(t *testing.T) {
			src, _, dst := fixture(t)
			if _, e := Create(src, dst, []string{p}); e == nil {
				t.Fatal("unsafe path accepted")
			}
			if _, e := os.Stat(dst); !os.IsNotExist(e) {
				t.Fatal("failed validation created output")
			}
		})
	}
}
func TestUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "binary", "no-newline", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			src, _, dst := fixture(t)
			p := filepath.Join(src, "unsafe")
			selection := []string{"unsafe"}
			switch kind {
			case "symlink":
				os.Symlink("hello.txt", p)
			case "hardlink":
				os.Link(filepath.Join(src, "hello.txt"), p)
			case "binary":
				os.WriteFile(p, []byte("bad\x00\n"), 0600)
			case "no-newline":
				os.WriteFile(p, []byte("bad"), 0600)
			case "duplicate":
				selection = []string{"hello.txt", "hello.txt"}
			}
			if _, e := Create(src, dst, selection); e == nil {
				t.Fatal("unsafe input accepted")
			}
		})
	}
}
func TestExportExtraAndSymlink(t *testing.T) {
	for _, kind := range []string{"extra", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			src, mod, dst := fixture(t)
			h, e := Create(src, dst, []string{"hello.txt"})
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { os.Chmod(dst, 0700) })
			if kind == "extra" {
				os.WriteFile(filepath.Join(mod, "extra"), []byte("unreviewed\n"), 0600)
			} else {
				os.Remove(filepath.Join(mod, "hello.txt"))
				os.Symlink(filepath.Join(src, "hello.txt"), filepath.Join(mod, "hello.txt"))
			}
			if _, e = Export(dst, mod, h); e == nil {
				t.Fatal("unreviewed change accepted")
			}
		})
	}
}

func TestInertPublicReferences(t *testing.T) {
	for _, contents := range []string{"API_KEY=anv://API_KEY\n", "API_KEY=synthetic-not-a-reference\n", "#comment\nAPI_KEY=anv://API_KEY\n"} {
		src, mod, dst := fixture(t)
		os.WriteFile(filepath.Join(src, ".anv"), []byte(contents), 0600)
		h, e := Create(src, dst, []string{".anv"})
		if contents != "API_KEY=anv://API_KEY\n" {
			if e == nil {
				t.Fatal("unsafe public manifest accepted")
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.Chmod(dst, 0700) })
		os.Remove(filepath.Join(mod, "hello.txt"))
		os.WriteFile(filepath.Join(mod, ".anv"), []byte("API_KEY=synthetic-not-a-reference\n"), 0600)
		if _, e = Export(dst, mod, h); e == nil {
			t.Fatal("literal values exported as public references")
		}
	}
}

func TestSnapshotCopyAndUntrustedEdits(t *testing.T) {
	src, _, dst := fixture(t)
	h, e := Create(src, dst, []string{"hello.txt"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.Chmod(dst, 0700) })
	s, e := Load(dst, h)
	if e != nil {
		t.Fatal(e)
	}
	view := s.Files()
	view["hello.txt"][0] = 'X'
	if string(s.Files()["hello.txt"]) != "before\n" {
		t.Fatal("caller mutated reviewed baseline")
	}
	for _, edits := range []map[string][]byte{nil, {"other.txt": []byte("foreign\n")}, {"hello.txt": []byte("missing newline")}, {"hello.txt": []byte("after\n"), "extra": []byte("foreign\n")}} {
		if _, e = s.Patch(edits); e == nil {
			t.Fatal("unsafe edit set accepted")
		}
	}
	patch, e := s.Patch(map[string][]byte{"hello.txt": []byte("after\n")})
	if e != nil || !strings.Contains(string(patch), "-before\n+after\n") {
		t.Fatal("valid in-memory edits rejected")
	}
}
