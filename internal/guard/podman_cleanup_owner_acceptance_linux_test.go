//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A real canonical owner process; the held unused stdin writer detects an
// accidental input/vault read. No WaitDelay or forced EOF can qualify it.
func checkPodmanCleanupOwnerCLI(t *testing.T, ctx context.Context, cli, profile, state, image, tx string, env []string, success bool) map[string]any {
	t.Helper()
	in, held, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	defer held.Close()
	child := exec.CommandContext(ctx, cli, "--runtime-state", state, "--podman-profile", profile, "work-recover", image, tx)
	var stdout, stderr bytes.Buffer
	child.Env, child.Stdin, child.Stdout, child.Stderr = env, in, &stdout, &stderr
	e = child.Run()
	code := 0
	if exit, ok := e.(*exec.ExitError); ok {
		code = exit.ExitCode()
	}
	if ctx.Err() != nil || stdout.Len()+stderr.Len() > 8192 {
		t.Fatal("cleanup CLI incomplete output/join", e)
	}
	if success {
		expected := fmt.Sprintf("Podman cleanup-only recovery completed for transaction %s; no files, output or guest status recovered\n", tx)
		if e != nil || stdout.String() != expected || stderr.Len() != 0 {
			t.Fatal("canonical cleanup-only CLI receipt", code, e, stderr.String())
		}
	} else if e == nil || code != 1 || stdout.Len() != 0 || bytes.Count(stderr.Bytes(), []byte{'\n'}) != 1 || !strings.HasPrefix(stderr.String(), "ANV: guard refused") {
		t.Fatal("canonical cleanup-only CLI did not refuse", code, e)
	}
	return map[string]any{"transaction": tx, "owner_cli_exit_code": code, "success": success, "stdout": append([]byte{}, stdout.Bytes()...), "stderr": append([]byte{}, stderr.Bytes()...), "stdout_sha256": serviceDigest(stdout.Bytes()), "stderr_sha256": serviceDigest(stderr.Bytes()), "unused_owner_stdin_writer_held_open": true, "real_output_eof_and_process_join": true}
}

// Synthetic producer-format control, not native recovery/cleanup acceptance.
// A nil []byte would encode null instead of the required empty base64 string.
func TestPodmanCleanupOwnerReceiptEncoding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-cli")
	script := `#!/bin/sh
test "$5" = work-recover || exit 99
if test "$ANV_SYNTHETIC_CLEANUP_CLI" = success; then
  printf 'Podman cleanup-only recovery completed for transaction %s; no files, output or guest status recovered\n' "$7"
else
  printf 'ANV: guard refused: Podman recovery requires an unspent complete cleanup seal\n' >&2
  exit 1
fi
`
	if os.WriteFile(path, []byte(script), 0700) != nil {
		t.Fatal("synthetic producer fixture")
	}
	for _, success := range []bool{true, false} {
		mode := "refusal"
		if success {
			mode = "success"
		}
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			receipt := checkPodmanCleanupOwnerCLI(t, ctx, path, "synthetic-profile", "synthetic-state", "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 32), []string{"ANV_SYNTHETIC_CLEANUP_CLI=" + mode}, success)
			raw, e := json.Marshal(receipt)
			if e != nil {
				t.Fatal(e)
			}
			var encoded struct {
				Stdout *string `json:"stdout"`
				Stderr *string `json:"stderr"`
			}
			if json.Unmarshal(raw, &encoded) != nil || encoded.Stdout == nil || encoded.Stderr == nil {
				t.Fatal("empty producer channel became null")
			}
			for _, value := range []*string{encoded.Stdout, encoded.Stderr} {
				if _, e := base64.StdEncoding.DecodeString(*value); e != nil {
					t.Fatal("producer channel is not base64")
				}
			}
			if success && *encoded.Stderr != "" || !success && *encoded.Stdout != "" {
				t.Fatal("empty producer channel is not explicit")
			}
		})
	}
}
