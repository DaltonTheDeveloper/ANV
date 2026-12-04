package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeStateCLIInitializationAndScope(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	var out bytes.Buffer
	if run(context.Background(), []string{"runtime-init", dir}, bytes.NewReader(nil), &out) != nil {
		t.Fatal("explicit state init")
	}
	b, e := os.ReadFile(filepath.Join(dir, ".anv-runtime-state"))
	if e != nil || string(b) != "ANV-RUNTIME-STATE-1" {
		t.Fatal("missing initialized state marker")
	}
	for _, args := range [][]string{
		{"runtime-init", ""}, {"runtime-init", dir},
		{"--runtime-state", "", "work"}, {"--runtime-state", dir},
		{"--runtime-state", dir, "trusted-run", "not-a-vault", "plan", "signature"},
		{"--runtime-state", dir, "guard", "image", "/probe"},
		{"--key-file", "not-a-key", "backend-recover", dir, "transaction"},
		{"backend-recover", dir, "../escape"},
		{"--runtime-state", dir, "podman-service", "not-a-profile"},
		{"--key-file", "not-a-key", "podman-service-init", "not-a-profile"},
		{"--key-file", "not-a-key", "podman-service-check", "not-a-profile"},
		{"--runtime-state", dir, "podman-service-check", "not-a-profile"},
	} {
		if run(context.Background(), args, bytes.NewReader(nil), &out) == nil {
			t.Fatal("invalid state scope accepted:", args[0])
		}
	}
}
