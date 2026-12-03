//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type finiteOwnerCLIControl struct {
	cli, profile, image, base, snapshot, digest string
	owner, source, key, mode                    string
	projected                                   bool
	env                                         []string
	plan, patch                                 []byte
	originals                                   map[string][]byte
	originalInfo                                map[string]os.FileInfo
}

func podmanNormalExpectedTree(t *testing.T, files map[string][]byte, mode string) map[string][]byte {
	t.Helper()
	if mode == "all-deleted" {
		return map[string][]byte{}
	}
	if mode == "noop" {
		return files
	}
	delete(files, "obsolete.txt")
	delete(files, "empty-old.txt")
	files["greeting.go"] = bytes.ReplaceAll(files["greeting.go"], []byte(`"before"`), []byte(`"after"`))
	files["nested/note.txt"], files["new-empty.txt"] = []byte("nested\n"), []byte{}
	probe, e := os.ReadFile("harness/probe/changes_linux.go")
	created := regexp.MustCompile("(?s)created := `([^`]+)`").FindAllSubmatch(probe, -1)
	if e != nil || len(created) != 1 {
		t.Fatal("pinned synthetic created Go source")
	}
	files["created_test.go"] = created[0][1]
	return files
}

// A second, independent normal transaction preserves the existing internal
// finite cases while testing the actual canonical owner CLI and patch bytes.
func checkPodmanFiniteOwnerCLI(t *testing.T, ctx context.Context, c finiteOwnerCLIControl) map[string]any {
	t.Helper()
	state := filepath.Join(c.base, "finite-cli-state")
	planPath, patchPath := filepath.Join(c.base, "finite-cli-plan.json"), filepath.Join(c.base, "finite-cli-review.patch")
	if InitRuntimeState(state) != nil || os.WriteFile(planPath, c.plan, 0600) != nil {
		t.Fatal("finite CLI private state/plan")
	}
	args := []string{"--runtime-state", state, "--podman-profile", c.profile}
	if c.projected {
		args = append(args, "project-work-changes", filepath.Join(c.owner, "owner.pub"))
	} else {
		args = append(args, "work-changes")
	}
	args = append(args, c.snapshot, c.digest, c.image, planPath, serviceDigest(c.plan), patchPath, "/work-probe", "reviewed-change", "finite-cli-"+c.mode, filepath.Join(c.source, "config.env"), filepath.Join(c.owner, "vault.bin"), c.key)
	// Keep a writer open with no bytes throughout the command. Reading owner
	// stdin would block; the actual guest must independently observe empty EOF.
	ownerInput, heldWriter, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer ownerInput.Close()
	defer heldWriter.Close()
	child := exec.CommandContext(ctx, c.cli, args...)
	var stdout, stderr bytes.Buffer
	child.Env, child.Stdin, child.Stdout, child.Stderr = c.env, ownerInput, &stdout, &stderr
	// No WaitDelay: successful process+copier completion must observe real EOF.
	e = child.Run()
	ownerCode, guestCode := 0, 0
	if c.mode == "stream-failure" {
		guestCode = 7
	}
	if exit, ok := e.(*exec.ExitError); ok {
		ownerCode = exit.ExitCode()
	}
	if ctx.Err() != nil || guestCode == 0 && e != nil || guestCode != 0 && (ownerCode != 1 || e == nil) {
		t.Fatal("finite canonical CLI result", ownerCode, e)
	}
	footer := fmt.Sprintf("reviewed patch exported (agent exit status %d; text-100644 convention; original modes unverified)\n", guestCode)
	if stdout.Len()+stderr.Len() > 1<<20 || !bytes.HasSuffix(stdout.Bytes(), []byte(footer)) || !bytes.Contains(stdout.Bytes(), []byte("ANV_REVIEWED_FINITE_STDIN_EOF\n")) || !bytes.Contains(stdout.Bytes(), []byte("ANV_REVIEWED_DONE\n")) || stderr.String() != "ANV_REVIEWED_FINITE_STDERR\n" {
		t.Fatal("finite CLI empty input/captured output/status footer")
	}
	for _, forbidden := range [][]byte{[]byte("synthetic-project-value"), []byte("synthetic-host-only")} {
		if bytes.Contains(stdout.Bytes(), forbidden) || bytes.Contains(stderr.Bytes(), forbidden) {
			t.Fatal("finite CLI exposed synthetic owner secret/environment")
		}
	}
	patch, e := os.ReadFile(patchPath)
	if e != nil || !bytes.Equal(patch, c.patch) {
		t.Fatal("finite CLI patch differs from independently intended tree", e)
	}
	for name, original := range c.originals {
		data, e := os.ReadFile(filepath.Join(c.source, name))
		info, se := os.Lstat(filepath.Join(c.source, name))
		before := c.originalInfo[name]
		if e != nil || se != nil || !bytes.Equal(data, original) || !os.SameFile(before, info) || before.Mode() != info.Mode() || !before.ModTime().Equal(info.ModTime()) {
			t.Fatal("finite CLI changed original source")
		}
	}
	entries, e := os.ReadDir(state)
	if e != nil || len(entries) > 132 {
		t.Fatal("finite CLI state enumeration")
	}
	tx := ""
	for _, entry := range entries {
		if name, ok := strings.CutSuffix(entry.Name(), ".podman-v2.000.json"); ok {
			if tx != "" || !podmanTransaction("org.anv.run", name) {
				t.Fatal("finite CLI transaction identity")
			}
			tx = name
		}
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
	if e != nil {
		t.Fatal("finite CLI complete journal", e)
	}
	defer j.close()
	if !j.state.work || !j.state.sealed || !j.state.done {
		t.Fatal("finite CLI did not complete original normal cleanup")
	}
	return map[string]any{"transaction": tx, "runtime_state": state, "owner_cli_exit_code": ownerCode, "verified_guest_exit_code": guestCode, "guest_empty_stdin_eof": true, "owner_stdin_writer_held_open": true, "captured_stdout_sha256": serviceDigest(stdout.Bytes()), "captured_stderr_sha256": serviceDigest(stderr.Bytes()), "captured_stdout": append([]byte(nil), stdout.Bytes()...), "captured_stderr": append([]byte(nil), stderr.Bytes()...), "patch_sha256": serviceDigest(patch), "records": append([][]byte(nil), j.records...), "source_retained": true, "complete_done_journal": true}
}
