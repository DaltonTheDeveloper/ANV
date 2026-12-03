//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func checkPodmanRejectedOwnerCLI(t *testing.T, ctx context.Context, c finiteOwnerCLIControl) map[string]any {
	t.Helper()
	state := filepath.Join(c.base, "rejected-cli-state")
	planPath, patchPath := filepath.Join(c.base, "rejected-cli-plan.json"), filepath.Join(c.base, "rejected-review.patch")
	if InitRuntimeState(state) != nil || os.WriteFile(planPath, c.plan, 0600) != nil {
		t.Fatal("rejected owner fixture")
	}
	args := []string{"--runtime-state", state, "--podman-profile", c.profile}
	if c.projected {
		args = append(args, "project-work-changes", filepath.Join(c.owner, "owner.pub"))
	} else {
		args = append(args, "work-changes")
	}
	args = append(args, c.snapshot, c.digest, c.image, planPath, serviceDigest(c.plan), patchPath, "/work-probe", "reviewed-change", "finite-cli-"+c.mode, filepath.Join(c.source, "config.env"), filepath.Join(c.owner, "vault.bin"), c.key)
	in, held, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	defer held.Close()
	child := exec.CommandContext(ctx, c.cli, args...)
	var stdout, stderr bytes.Buffer
	child.Env, child.Stdin, child.Stdout, child.Stderr = c.env, in, &stdout, &stderr
	e = child.Run() // real copier EOF, no WaitDelay
	exit, ok := e.(*exec.ExitError)
	if ctx.Err() != nil || !ok || exit.ExitCode() != 1 || stdout.Len() != 0 || stderr.Len() > 8192 {
		t.Fatal("rejected owner result/refusal", e)
	}
	if _, e := os.Lstat(patchPath); !os.IsNotExist(e) {
		t.Fatal("rejected exit exported a patch")
	}
	entries, e := os.ReadDir(state)
	if e != nil || len(entries) > 132 {
		t.Fatal("rejected owner state")
	}
	tx := ""
	for _, entry := range entries {
		if candidate, ok := strings.CutSuffix(entry.Name(), ".podman-v2.000.json"); ok {
			if tx != "" || !podmanTransaction("org.anv.run", candidate) {
				t.Fatal("rejected owner transaction")
			}
			tx = candidate
		}
	}
	expected := fmt.Sprintf("ANV: guard refused: Podman result policy refusal; Podman transaction %s returned no result; exact cleanup completed; no reviewed files or guest status returned\n", tx)
	if stderr.String() != expected {
		t.Fatal("rejected owner checked-cleanup diagnostic", stderr.String())
	}
	api, e := newPodmanAPI(ctx, c.profile)
	if e != nil {
		t.Fatal(e)
	}
	binding, e := makeV2Binding(ctx, api, c.image, tx)
	api.close()
	if e != nil {
		t.Fatal(e)
	}
	j, e := loadV2Journal(state, binding)
	if e != nil || !j.state.work || !j.state.sealed || !j.state.done || !j.current() {
		t.Fatal("rejected owner complete original cleanup", e)
	}
	defer j.close()
	return map[string]any{"transaction": tx, "runtime_state": state, "owner_cli_exit_code": 1, "owner_stdout_empty": true, "captured_stdout": []byte{}, "captured_stderr": append([]byte{}, stderr.Bytes()...), "captured_stdout_sha256": serviceDigest(nil), "captured_stderr_sha256": serviceDigest(stderr.Bytes()), "unused_owner_stdin_writer_held_open": true, "real_output_eof_and_process_join": true, "owner_result_refused": true, "patch_withheld": true, "cleanup_completed": true, "guest_status_returned": false, "records": append([][]byte(nil), j.records...)}
}
