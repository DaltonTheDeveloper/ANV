//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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
	authority := c.mode == "plan-change" || c.mode == "signer-change"
	probeMode := "finite-cli-" + c.mode
	if authority {
		probeMode = "finite-cli-authority"
	}
	args = append(args, c.snapshot, c.digest, c.image, planPath, serviceDigest(c.plan), patchPath, "/work-probe", "reviewed-change", probeMode, filepath.Join(c.source, "config.env"), filepath.Join(c.owner, "vault.bin"), c.key)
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
	var authorityProof, mutationProof map[string]any
	if authority {
		path, before := planPath, c.plan
		if c.mode == "signer-change" {
			if !c.projected {
				t.Fatal("signer authority requires projected snapshot")
			}
			path = filepath.Join(c.owner, "owner.pub")
			before, e = os.ReadFile(path)
			if e != nil || len(before) != ed25519.PublicKeySize {
				t.Fatal("original signer")
			}
		}
		var capturedOut, capturedErr []byte
		capturedOut, capturedErr, authorityProof, e = runFiniteAuthorityPublication(ctx, child, func() error {
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				return Err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
				return Err
			}
			f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			opened, err := f.Stat()
			if err != nil || !os.SameFile(info, opened) {
				return Err
			}
			original, err := io.ReadAll(io.LimitReader(f, 65537))
			if err != nil || len(original) > 65536 || !bytes.Equal(original, before) {
				return Err
			}
			changed := append(append([]byte(nil), before...), '\n')
			if c.mode == "signer-change" {
				changed, _, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					return err
				}
			}
			n, err := f.WriteAt(changed, 0)
			if err != nil || n != len(changed) || f.Truncate(int64(len(changed))) != nil || f.Sync() != nil {
				return Err
			}
			current := make([]byte, len(changed))
			n, err = f.ReadAt(current, 0)
			written, we := f.Stat()
			closeError := f.Close()
			after, se := os.Lstat(path)
			if err != nil || n != len(current) || we != nil || closeError != nil || written.Size() != int64(len(changed)) || se != nil || !os.SameFile(info, after) || !os.SameFile(info, written) || after.Mode() != info.Mode() || !bytes.Equal(current, changed) || bytes.Equal(current, before) {
				return Err
			}
			// The command helper adds pipe/EOF proof after this callback returns.
			mutationProof = map[string]any{"mode": c.mode, "before_sha256": serviceDigest(before), "after_sha256": serviceDigest(current), "identity": fmt.Sprintf("unix:%d:%d", stat.Dev, stat.Ino), "synced": true}
			return nil
		})
		// Preserve mutation proof separately from the helper's returned pipe proof.
		stdout.Write(capturedOut)
		stderr.Write(capturedErr)
	} else {
		// No WaitDelay: successful process+copier completion requires real EOF.
		e = child.Run()
	}
	ownerCode, guestCode := 0, 0
	if c.mode == "stream-failure" {
		guestCode = 7
	}
	if exit, ok := e.(*exec.ExitError); ok {
		ownerCode = exit.ExitCode()
	}
	if ctx.Err() != nil || authority && (ownerCode != 1 || e == nil || authorityProof == nil || mutationProof == nil) || !authority && (guestCode == 0 && e != nil || guestCode != 0 && (ownerCode != 1 || e == nil)) {
		t.Fatal("finite canonical CLI result", ownerCode, e)
	}
	footer := fmt.Sprintf("reviewed patch exported (agent exit status %d; text-100644 convention; original modes unverified)\n", guestCode)
	expectedStderr := "ANV_REVIEWED_FINITE_STDERR\n"
	if authority {
		expectedStderr += "ANV: operation refused (invalid input, permissions, or incomplete feature)\n"
	}
	if stdout.Len()+stderr.Len() > 1<<20 || !authority && !bytes.HasSuffix(stdout.Bytes(), []byte(footer)) || !bytes.Contains(stdout.Bytes(), []byte("ANV_REVIEWED_FINITE_STDIN_EOF\n")) || !bytes.Contains(stdout.Bytes(), []byte("ANV_REVIEWED_DONE\n")) || stderr.String() != expectedStderr {
		t.Fatal("finite CLI empty input/captured output/status footer")
	}
	for _, forbidden := range [][]byte{[]byte("synthetic-project-value"), []byte("synthetic-host-only")} {
		if bytes.Contains(stdout.Bytes(), forbidden) || bytes.Contains(stderr.Bytes(), forbidden) {
			t.Fatal("finite CLI exposed synthetic owner secret/environment")
		}
	}
	var patch []byte
	if authority {
		expected := finiteAuthorityPrefix + "ANV_FINITE_AUTHORITY_PUBLIC_OUTPUT=" + strings.Repeat("A", finiteAuthorityPayloadBytes) + "\nANV_REVIEWED_CONFINEMENT_OK\nANV_REVIEWED_MODE=full\nANV_REVIEWED_ARCH=" + runtime.GOARCH + "\nANV_FINITE_AUTHORITY_TESTS_PASS\nANV_REVIEWED_DONE\n"
		if _, err := os.Lstat(patchPath); !os.IsNotExist(err) || stdout.String() != expected {
			t.Fatal("finite authority patch/footer/output")
		}
	} else {
		patch, e = os.ReadFile(patchPath)
	}
	if !authority && (e != nil || !bytes.Equal(patch, c.patch)) {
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
	proof := map[string]any{"transaction": tx, "runtime_state": state, "owner_cli_exit_code": ownerCode, "verified_guest_exit_code": guestCode, "guest_empty_stdin_eof": true, "owner_stdin_writer_held_open": true, "captured_stdout_sha256": serviceDigest(stdout.Bytes()), "captured_stderr_sha256": serviceDigest(stderr.Bytes()), "captured_stdout": append([]byte(nil), stdout.Bytes()...), "captured_stderr": append([]byte(nil), stderr.Bytes()...), "patch_sha256": serviceDigest(patch), "records": append([][]byte(nil), j.records...), "source_retained": true, "complete_done_journal": true}
	if authority {
		delete(proof, "patch_sha256")
		delete(proof, "verified_guest_exit_code")
		proof["expected_guest_exit_code"] = guestCode
		proof["owner_authority_refused"], proof["patch_withheld"] = true, true
		proof["publication_pacing"], proof["authority_mutation"] = authorityProof, mutationProof
	}
	return proof
}
