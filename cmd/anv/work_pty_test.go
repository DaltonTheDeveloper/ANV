package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

type ptySyntheticProjection struct{ private ed25519.PrivateKey }

func (ptySyntheticProjection) Validate(*os.Root, string) error      { return nil }
func (ptySyntheticProjection) Allow(string, *os.File, []byte) error { return nil }
func (p ptySyntheticProjection) Attest(b []byte) ([]byte, error) {
	return ed25519.Sign(p.private, append([]byte("ANV-PROJECTION-1\n"), b...)), nil
}

func TestPTYCLISelectionAndProjection(t *testing.T) {
	base := t.TempDir()
	t.Cleanup(func() {
		filepath.WalkDir(base, func(p string, d fs.DirEntry, e error) error {
			if e == nil && d.IsDir() {
				os.Chmod(p, 0700)
			}
			return e
		})
	})
	source := filepath.Join(base, "source")
	if os.Mkdir(source, 0700) != nil || os.WriteFile(filepath.Join(source, "main.txt"), []byte("synthetic\n"), 0600) != nil {
		t.Fatal("synthetic source")
	}
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	publicPath := filepath.Join(base, "owner.pub")
	if os.WriteFile(publicPath, public, 0600) != nil {
		t.Fatal("public authority")
	}
	legacy, signed := filepath.Join(base, "legacy"), filepath.Join(base, "signed")
	legacyDigest, e := stage.Create(source, legacy, []string{"main.txt"})
	if e != nil {
		t.Fatal(e)
	}
	signedDigest, e := stage.CreateProjected(source, signed, []string{"main.txt"}, ptySyntheticProjection{private})
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(base, "runtime")
	if run(context.Background(), []string{"runtime-init", state}, nil, &bytes.Buffer{}) != nil {
		t.Fatal("runtime state")
	}
	image := "sha256:" + strings.Repeat("a", 64)
	for _, project := range []bool{false, true} {
		for _, journal := range []bool{false, true} {
			patch := filepath.Join(base, "never.patch")
			args := []string{"work-pty", legacy, legacyDigest, image, patch, "/bin/sh"}
			if project {
				args = []string{"project-work-pty", publicPath, signed, signedDigest, image, patch, "/bin/sh"}
			}
			if journal {
				args = append([]string{"--runtime-state", state}, args...)
			}
			e := run(context.Background(), args, bytes.NewReader(nil), &bytes.Buffer{})
			if e == nil || runtime.GOOS == "linux" && !strings.Contains(e.Error(), "PTY requires") {
				t.Fatal("PTY dispatch/projection was lost before terminal preflight", project, journal, e)
			}
			if _, e := os.Stat(patch); !os.IsNotExist(e) {
				t.Fatal("refused terminal produced a patch")
			}
		}
	}
	// A valid public authority cannot upgrade an unsigned legacy snapshot.
	if e := run(context.Background(), []string{"project-work-pty", publicPath, legacy, legacyDigest, image, filepath.Join(base, "downgrade.patch"), "/bin/sh"}, nil, &bytes.Buffer{}); e == nil || strings.Contains(e.Error(), "PTY requires") {
		t.Fatal("project PTY skipped signed projection verification")
	}
	if run(context.Background(), []string{"--key-file", "never-read", "work-pty", legacy, legacyDigest, image, "never.patch", "/bin/sh"}, nil, &bytes.Buffer{}) == nil {
		t.Fatal("unlock key accepted by PTY command")
	}
}
