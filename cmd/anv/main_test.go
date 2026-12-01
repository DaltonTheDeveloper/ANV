package main

import (
	"bytes"
	"context"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"os"
	"path/filepath"
	"testing"
)

func TestSyntheticFlow(t *testing.T) {
	d := t.TempDir()
	v := filepath.Join(d, "private")
	if e := securefs.MkdirPrivate(v); e != nil {
		t.Fatal(e)
	}
	src := filepath.Join(d, "input")
	plain := []byte("API_KEY=synthetic-only-never-real\n")
	os.WriteFile(src, plain, 0600)
	pub := filepath.Join(d, "public.anv")
	key := bytes.Repeat([]byte{7}, 32)
	var out bytes.Buffer
	if e := run(context.Background(), []string{"import", src, v, pub}, bytes.NewReader(key), &out); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(out.Bytes(), []byte("synthetic-only")) {
		t.Fatal("secret output")
	}
	b, _ := os.ReadFile(pub)
	if string(b) != "API_KEY=anv://API_KEY\n" {
		t.Fatal("bad public file")
	}
	b, _ = os.ReadFile(src)
	if !bytes.Equal(b, plain) {
		t.Fatal("source modified")
	}
	out.Reset()
	if e := run(context.Background(), []string{"list", v}, bytes.NewReader(key), &out); e != nil || out.String() != "API_KEY\n" {
		t.Fatal("list failed")
	}
	out.Reset()
	if e := run(context.Background(), []string{"doctor", v}, bytes.NewReader(key), &out); e != nil || out.String() != "vault: ok\n" {
		t.Fatal("doctor failed")
	}
	for _, cmd := range []string{"print", "run", "approve", "guard"} {
		if e := run(context.Background(), []string{cmd, v}, bytes.NewReader(key), &out); e == nil {
			t.Fatal("incomplete command accepted")
		}
	}
}
func TestKeyReject(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 100} {
		if e := run(context.Background(), []string{"list", "unused"}, bytes.NewReader(make([]byte, n)), &bytes.Buffer{}); e == nil {
			t.Fatal("bad key accepted")
		}
	}
}

func TestOwnerKeyFileInsideDeclaredSourceRefusedBeforeOutputs(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "project")
	var out bytes.Buffer
	if e := run(context.Background(), []string{"vault-init", source}, bytes.NewReader(nil), &out); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(source, "vault.key")
	if e := run(context.Background(), []string{"keygen", keyPath}, bytes.NewReader(nil), &out); e != nil {
		t.Fatal(e)
	}
	key, e := os.ReadFile(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	if e := os.WriteFile(filepath.Join(source, "config.env"), []byte("A=synthetic\n"), 0600); e != nil {
		t.Fatal(e)
	}
	private := filepath.Join(base, "private")
	public := filepath.Join(source, ".anv")
	if e := run(context.Background(), []string{"--key-file", keyPath, "migrate", source, "config.env", private, public}, bytes.NewReader(nil), &out); e == nil {
		t.Fatal("source key accepted")
	}
	for _, path := range []string{private, public} {
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("key refusal created output")
		}
	}
	if e := run(context.Background(), []string{"migrate", source, "config.env", private, public}, bytes.NewReader(key), &out); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "main.txt"), []byte("reviewed source\n"), 0600); e != nil {
		t.Fatal(e)
	}
	snapshot := filepath.Join(base, "snapshot")
	if e := run(context.Background(), []string{"--key-file", keyPath, "project-stage", private, source, snapshot, "main.txt"}, bytes.NewReader(nil), &out); e == nil {
		t.Fatal("stage source key accepted")
	}
	if _, e := os.Stat(snapshot); !os.IsNotExist(e) {
		t.Fatal("key refusal created snapshot")
	}
	if e := run(context.Background(), []string{"--key-file", keyPath, "migrate", "", "config.env", filepath.Join(base, "empty-private"), filepath.Join(source, "empty.anv")}, bytes.NewReader(nil), &out); e == nil {
		t.Fatal("empty source bypassed key geometry")
	}
}

func TestOwnerKeyFilesNeverBecomeAgentInputOrOutput(t *testing.T) {
	d := t.TempDir()
	keys := filepath.Join(d, "keys")
	var out bytes.Buffer
	call := func(args ...string) error { return run(context.Background(), args, bytes.NewReader(nil), &out) }
	if e := call("vault-init", keys); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(keys, "old.key")
	nextPath := filepath.Join(keys, "new.key")
	if e := call("keygen", keyPath); e != nil {
		t.Fatal(e)
	}
	if e := call("keygen", nextPath); e != nil {
		t.Fatal(e)
	}
	owner := filepath.Join(d, "owner")
	if e := call("vault-init", owner); e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(d, "source.env")
	os.WriteFile(source, []byte("A=synthetic-only\r\n"), 0600)
	if e := call("--key-file", keyPath, "import", source, owner, filepath.Join(d, "public.anv")); e != nil {
		t.Fatal(e)
	}
	if e := call("--key-file", keyPath, "--new-key-file", nextPath, "rotate", owner, filepath.Join(d, "rotated"), filepath.Join(d, "rotated.anv")); e != nil {
		t.Fatal(e)
	}
	if e := call("--key-file", nextPath, "list", filepath.Join(d, "rotated")); e != nil {
		t.Fatal(e)
	}
	if e := call("--key-file", keyPath, "work", "unused"); e == nil {
		t.Fatal("owner key option accepted for untrusted work")
	}
	if e := call("keygen", keyPath); e == nil {
		t.Fatal("key overwritten")
	}
	key, e := os.ReadFile(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(out.Bytes(), key) || bytes.Contains(out.Bytes(), []byte("synthetic-only")) {
		t.Fatal("secret printed")
	}
}
