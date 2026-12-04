package vault

import (
	"bytes"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateKeyFileGeneration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if e := securefs.MkdirPrivate(dir); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "vault.key")
	if e := GenerateKeyFile(path); e != nil {
		t.Fatal(e)
	}
	key, e := KeyFile(path)
	if e != nil || len(key) != 32 {
		t.Fatal("private key read failed")
	}
	defer clear(key)
	if e = GenerateKeyFile(path); e == nil {
		t.Fatal("key overwritten")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(after, key) {
		t.Fatal("original key changed")
	}
	if e = GenerateKeyFile(filepath.Join(dir, "other.key")); e != nil {
		t.Fatal(e)
	}
	other, e := KeyFile(filepath.Join(dir, "other.key"))
	if e != nil || bytes.Equal(other, key) {
		t.Fatal("keys not independent")
	}
	clear(other)
}

func TestKeyFileSourceGeometryUsesActualAncestry(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "project")
	if e := securefs.MkdirPrivate(source); e != nil {
		t.Fatal(e)
	}
	nested := filepath.Join(source, "keys")
	sibling := source + "-keys"
	for _, dir := range []string{source, nested, sibling} {
		if dir != source {
			if e := securefs.MkdirPrivate(dir); e != nil {
				t.Fatal(e)
			}
		}
		file := filepath.Join(dir, "vault.key")
		if e := GenerateKeyFile(file); e != nil {
			t.Fatal(e)
		}
		key, e := KeyFileForSource(file, source)
		if dir == sibling {
			if e != nil || len(key) != 32 {
				t.Fatal("lexical sibling incorrectly rejected")
			}
			clear(key)
		} else if e == nil {
			clear(key)
			t.Fatal("in-source key accepted")
		}
	}
	if key, e := KeyFileForSource(filepath.Join(sibling, "vault.key"), ""); e == nil {
		clear(key)
		t.Fatal("empty source accepted")
	}
}
