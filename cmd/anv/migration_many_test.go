package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateManyOwnerCLI(t *testing.T) {
	base := t.TempDir()
	source, dest := filepath.Join(base, "source"), filepath.Join(base, "private")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	for name, raw := range map[string]string{"config.env": "FIRST=synthetic-first\n", ".env.local": "SECOND=synthetic-second\n"} {
		if e := os.WriteFile(filepath.Join(source, name), []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
	}
	key := bytes.Repeat([]byte{84}, 32)
	var out bytes.Buffer
	if e := run(context.Background(), []string{"migrate-many", source, dest, filepath.Join(source, ".anv"), "config.env", ".env.local"}, bytes.NewReader(key), &out); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(out.Bytes(), []byte("synthetic")) || out.String() != "migration complete; all originals unchanged; use project-stage/project-work for isolated agents\n" {
		t.Fatal("unexpected owner output")
	}
	out.Reset()
	if e := run(context.Background(), []string{"list", dest}, bytes.NewReader(key), &out); e != nil || out.String() != "FIRST\nSECOND\n" {
		t.Fatal("merged names unavailable")
	}
	for _, name := range []string{"config.env", ".env.local"} {
		if e := run(context.Background(), []string{"project-stage", dest, source, filepath.Join(base, "refused-"+name), name}, bytes.NewReader(key), &out); e == nil {
			t.Fatal("original entered owner projection")
		}
	}
}

func TestMigrateManyKeySelectorAndCountRefusals(t *testing.T) {
	for _, args := range [][]string{
		{"--key-file", "unused", "migrate-many"},
		{"--key-file", "unused", "migrate-many", "source", "private", "public", "only-one"},
		{"--key-file", "unused", "--new-key-file", "unused", "migrate-many", "source", "private", "public", "one", "two"},
	} {
		if e := run(context.Background(), args, bytes.NewReader(nil), &bytes.Buffer{}); e == nil {
			t.Fatal("invalid key selector/count accepted")
		}
	}
	base := t.TempDir()
	source := filepath.Join(base, "source")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(source, "unsafe-owner-key")
	if e := os.WriteFile(keyPath, bytes.Repeat([]byte{85}, 32), 0600); e != nil {
		t.Fatal(e)
	}
	dest, public := filepath.Join(base, "private"), filepath.Join(source, ".anv")
	if e := run(context.Background(), []string{"--key-file", keyPath, "migrate-many", source, dest, public, "a.env", "b.env"}, bytes.NewReader(nil), &bytes.Buffer{}); e == nil {
		t.Fatal("key under source accepted")
	}
	for _, p := range []string{dest, public} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("invalid key geometry created output")
		}
	}
}
