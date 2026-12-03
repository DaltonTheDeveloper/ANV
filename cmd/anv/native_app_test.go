package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func ownerApplicationFixture(t *testing.T) (string, string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "owner")
	if securefs.MkdirPrivate(base) != nil {
		t.Fatal("private fixture")
	}
	program := filepath.Join(base, "main.go")
	if os.WriteFile(program, []byte("package main\nfunc main() {}\n"), 0600) != nil {
		t.Fatal("probe source")
	}
	built := filepath.Join(base, "built")
	tool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		tool += ".exe"
		built += ".exe"
	}
	child := exec.Command(tool, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", built, program)
	child.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "GOFLAGS=", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local")
	if out, e := child.CombinedOutput(); e != nil {
		t.Fatalf("native build fixture: %v: %s", e, out)
	}
	data, e := os.ReadFile(built)
	if e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(base, "input")
	f, e := securefs.OpenFile(source, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	n, e := f.Write(data)
	mode := f.Chmod(0700)
	closed := f.Close()
	if e != nil || n != len(data) || mode != nil || closed != nil {
		t.Fatal("private input fixture")
	}
	return source, filepath.Join(base, "bundle")
}

func TestOwnerApplicationBundleCLI(t *testing.T) {
	source, bundle := ownerApplicationFixture(t)
	original, e := os.ReadFile(source)
	if e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	if e := run(context.Background(), []string{"app-stage", source, bundle}, workPlanNoRead{}, &out); e != nil {
		t.Fatal(e)
	}
	manifest, e := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])
	if out.String() != "owner-private application bundle staged: sha256="+digest+"; execution and credential delivery unsupported\n" {
		t.Fatal("bundle output", out.String())
	}
	out.Reset()
	if e := run(context.Background(), []string{"app-check", bundle, digest}, workPlanNoRead{}, &out); e != nil {
		t.Fatal(e)
	}
	if out.String() != "owner-private application bundle matches reviewed digest; execution and credential delivery unsupported\n" {
		t.Fatal("check output")
	}
	for _, args := range [][]string{{"app-stage", source, bundle}, {"app-check", bundle, strings.Repeat("0", 64)}} {
		out.Reset()
		if e := run(context.Background(), args, workPlanNoRead{}, &out); e == nil || out.Len() != 0 {
			t.Fatal("closed owner bundle refusal", args, e)
		}
	}
	retained, e := os.ReadFile(source)
	if e != nil || !bytes.Equal(retained, original) {
		t.Fatal("original changed")
	}
}

func TestOwnerApplicationBundleClosedAuthorityAndOutput(t *testing.T) {
	source, bundle := ownerApplicationFixture(t)
	for _, args := range [][]string{
		{"app-stage", source}, {"app-stage", source, bundle, "/program"}, {"app-check", bundle, "bad"},
		{"--key-file", "must-not-open", "app-stage", source, bundle},
		{"--runtime-state", "state", "app-stage", source, bundle},
		{"--runtime-state", "state", "--podman-profile", "profile", "app-stage", source, bundle},
		{"work-plan", bundle, "app-stage", source, bundle},
	} {
		var out bytes.Buffer
		if e := run(context.Background(), args, workPlanNoRead{}, &out); e == nil || out.Len() != 0 {
			t.Fatal("unexpected authority", args, e)
		}
	}
	if _, e := os.Lstat(bundle); !os.IsNotExist(e) {
		t.Fatal("refusal created bundle")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := run(ctx, []string{"app-stage", source, bundle}, workPlanNoRead{}, io.Discard); e == nil {
		t.Fatal("pre-cancelled staging")
	}
	if _, e := os.Lstat(bundle); !os.IsNotExist(e) {
		t.Fatal("pre-cancelled staging created bundle")
	}
	sentinel := errors.New("output failed")
	if e := run(context.Background(), []string{"app-stage", source, bundle}, workPlanNoRead{}, cleanupFailWriter{sentinel}); e != sentinel {
		t.Fatal("writer error lost", e)
	}
	// Completed preparation is retained when owner output fails. No launch,
	// approval or credential delivery is inferred from that existing directory.
	manifest, e := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])
	if e := run(context.Background(), []string{"app-check", bundle, digest}, workPlanNoRead{}, cleanupShortWriter{}); e != io.ErrShortWrite {
		t.Fatal("short status", e)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	if e := run(ctx, []string{"app-check", bundle, digest}, workPlanNoRead{}, capabilityCancelWriter{cancel}); e != context.Canceled {
		t.Fatal("status-time cancellation", e)
	}
}
