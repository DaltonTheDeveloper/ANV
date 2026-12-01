package vault

import (
	"bytes"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func root(t *testing.T) *os.Root {
	t.Helper()
	d := filepath.Join(t.TempDir(), "private")
	if e := securefs.MkdirPrivate(d); e != nil {
		t.Fatal(e)
	}
	r, e := PrivateRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	return r
}
func TestImport(t *testing.T) {
	r := root(t)
	key := bytes.Repeat([]byte{42}, 32)
	p := []byte("Z=synthetic-secret-only\nA=\n")
	refs, e := Import(r, key, p)
	if e != nil || refs != "A=anv://A\nZ=anv://Z\n" {
		t.Fatal("import failed")
	}
	b, e := read(r, "vault.bin")
	if e != nil || bytes.Contains(b, []byte("synthetic-secret-only")) {
		t.Fatal("plaintext stored")
	}
	n, e := Names(r, key)
	if e != nil || len(n) != 2 || n[0] != "A" || n[1] != "Z" {
		t.Fatal("names failed")
	}
	if _, e = Import(r, key, p); e == nil {
		t.Fatal("overwrite permitted")
	}
	if _, e = Names(r, bytes.Repeat([]byte{1}, 32)); e == nil {
		t.Fatal("wrong key accepted")
	}
}
func TestTampering(t *testing.T) {
	k := bytes.Repeat([]byte{3}, 32)
	b, e := seal(k, []byte("A=synthetic"))
	if e != nil {
		t.Fatal(e)
	}
	for i := range b {
		bad := bytes.Clone(b)
		bad[i] ^= 1
		if _, e = open(k, bad); e == nil {
			t.Fatal("tampering accepted")
		}
	}
	for i := 0; i < len(b); i++ {
		if _, e = open(k, b[:i]); e == nil {
			t.Fatal("truncation accepted")
		}
	}
}
func TestPermissionsAndLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode regression; native DACL/reparse controls are in securefs")
	}
	d := t.TempDir()
	os.Chmod(d, 0755)
	if r, e := PrivateRoot(d); e == nil {
		r.Close()
		t.Fatal("public directory accepted")
	}
	os.Chmod(d, 0700)
	link := filepath.Join(t.TempDir(), "link")
	if e := os.Symlink(d, link); e != nil {
		t.Fatal(e)
	}
	if r, e := PrivateRoot(link); e == nil {
		r.Close()
		t.Fatal("symlink accepted")
	}
	r, e := PrivateRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	outside := filepath.Join(t.TempDir(), "data")
	os.WriteFile(outside, []byte("synthetic"), 0600)
	if e = os.Symlink(outside, filepath.Join(d, "vault.bin")); e != nil {
		t.Fatal(e)
	}
	if _, e = read(r, "vault.bin"); e == nil {
		t.Fatal("vault symlink followed")
	}
	if _, e = Import(r, bytes.Repeat([]byte{4}, 32), []byte("A=synthetic")); e == nil {
		t.Fatal("symlink overwritten")
	}
}
func TestKey(t *testing.T) {
	for _, n := range []int{0, 31, 33, 100} {
		if _, e := Key(bytes.NewReader(make([]byte, n))); e == nil {
			t.Fatal("bad key accepted")
		}
	}
}
