package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
)

type changeWorkFixture struct {
	args                                        []string
	base, source, snapshot, public, plan, patch string
}

func newChangeWorkFixture(t *testing.T, project, pty, allDeleted bool) changeWorkFixture {
	t.Helper()
	f := changeWorkFixture{base: t.TempDir()}
	t.Cleanup(func() {
		_ = filepath.WalkDir(f.base, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			mode := os.FileMode(0600)
			if d.IsDir() {
				mode = 0700
			}
			return os.Chmod(p, mode)
		})
	})
	f.source = filepath.Join(f.base, "source")
	f.snapshot = filepath.Join(f.base, "snapshot")
	f.public = filepath.Join(f.base, "owner.pub")
	f.plan = filepath.Join(f.base, "plan.json")
	f.patch = filepath.Join(f.base, "review.patch")
	if e := os.Mkdir(f.source, 0700); e != nil {
		t.Fatal(e)
	}
	names := []string{"main.txt", "gone.txt"}
	for name, data := range map[string][]byte{"main.txt": []byte("before\n"), "gone.txt": {}} {
		if e := os.WriteFile(filepath.Join(f.source, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if !allDeleted {
		names = append(names, ".anv")
		if e := os.WriteFile(filepath.Join(f.source, ".anv"), []byte("API_KEY=anv://API_KEY\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.public, pub, 0600); e != nil {
		t.Fatal(e)
	}
	var digest string
	if project {
		digest, e = stage.CreateProjected(f.source, f.snapshot, names, ptySyntheticProjection{key})
	} else {
		digest, e = stage.Create(f.source, f.snapshot, names)
	}
	if e != nil {
		t.Fatal(e)
	}
	var baseline *stage.Snapshot
	if project {
		baseline, e = stage.LoadProjected(f.snapshot, digest, pub)
	} else {
		baseline, e = stage.Load(f.snapshot, digest)
	}
	if e != nil {
		t.Fatal(e)
	}
	create, remove := []string{"new.txt", "empty.txt"}, []string{"gone.txt"}
	if allDeleted {
		create = nil
		remove = []string{"main.txt", "gone.txt"}
	}
	raw, e := baseline.NewChangePlan(create, remove)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.plan, raw, 0600); e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(raw)
	command := "work-changes"
	if pty {
		command += "-pty"
	}
	f.args = []string{command, f.snapshot, digest, "sha256:" + strings.Repeat("a", 64), f.plan, hex.EncodeToString(hash[:]), f.patch, "/probe", "edit"}
	if project {
		f.args = append([]string{"project-" + command, f.public}, f.args[1:]...)
	}
	return f
}

// This exercises dispatch/authority/publication only. The callback is not a
// sandbox or native acceptance substitute; real root-run workflows are separate.
func TestReviewedWorkspaceCLIFlowAndRevalidation(t *testing.T) {
	for _, name := range []string{"legacy", "signed", "legacy-pty", "signed-pty", "all-deleted", "runtime-error", "cancel", "pre-cancel", "changed-plan", "changed-baseline", "changed-public", "unapproved-delete", "extra", "binary", "literal-refs", "oversize", "stream-failure", "pty-failure", "pty-known-zero", "pty-known-seven", "missing-status", "existing-output", "bad-plan-digest"} {
		t.Run(name, func(t *testing.T) {
			project := name == "signed" || name == "signed-pty" || name == "changed-public"
			pty := strings.HasSuffix(name, "-pty") || strings.HasPrefix(name, "pty-")
			f := newChangeWorkFixture(t, project, pty, name == "all-deleted")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "pre-cancel" {
				cancel()
			}
			if name == "existing-output" {
				if e := os.WriteFile(f.patch, []byte("retained"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if name == "bad-plan-digest" {
				f.args[5] = strings.Repeat("0", 64)
			}
			calls := 0
			started := time.Now()
			work := func(child context.Context, state, image string, files map[string][]byte, paths, argv []string, _ io.Reader, _ io.Writer, terminal bool) (map[string][]byte, *int, error) {
				calls++
				deadline, ok := child.Deadline()
				if !ok || deadline.Before(started.Add(30*time.Minute)) || deadline.After(time.Now().Add(30*time.Minute)) {
					t.Fatal("reviewed Work session budget changed")
				}
				if state != "synthetic-state" || image != "sha256:"+strings.Repeat("a", 64) || terminal != pty || strings.Join(argv, ",") != "/probe,edit" || len(paths) < len(files) {
					t.Fatal("wrong guarded dispatch")
				}
				if name == "runtime-error" {
					return nil, nil, guard.Err
				}
				if name == "all-deleted" {
					return map[string][]byte{}, new(int), nil
				}
				files["main.txt"] = []byte("after\n")
				delete(files, "gone.txt")
				files["new.txt"] = []byte("new\n")
				files["empty.txt"] = []byte{}
				switch name {
				case "cancel":
					cancel()
				case "changed-plan":
					if e := os.WriteFile(f.plan, []byte("{}"), 0600); e != nil {
						t.Fatal(e)
					}
				case "changed-baseline":
					p := filepath.Join(f.snapshot, "main.txt")
					if os.Chmod(p, 0600) != nil || os.WriteFile(p, []byte("changed\n"), 0600) != nil {
						t.Fatal("baseline mutation")
					}
				case "changed-public":
					if e := os.WriteFile(f.public, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
						t.Fatal(e)
					}
				case "unapproved-delete":
					delete(files, "main.txt")
				case "extra":
					files["undeclared.txt"] = []byte("extra\n")
				case "binary":
					files["main.txt"] = []byte{0}
				case "literal-refs":
					files[".anv"] = []byte("API_KEY=literal\n")
				case "oversize":
					files["main.txt"] = bytes.Repeat([]byte{'a'}, (1<<20)+1)
				case "missing-status":
					return files, nil, nil
				case "pty-known-zero":
					return files, new(int), nil
				case "stream-failure", "pty-failure", "pty-known-seven":
					status := 7
					if name == "pty-failure" {
						status = 125
					}
					return files, &status, nil
				}
				if pty {
					return files, nil, nil
				}
				return files, new(int), nil
			}
			var output bytes.Buffer
			e := runWorkChangesUsing(ctx, f.args, bytes.NewReader(nil), &output, "synthetic-state", work)
			good := name == "legacy" || name == "signed" || name == "legacy-pty" || name == "signed-pty" || name == "all-deleted" || name == "stream-failure" || name == "pty-known-zero" || name == "pty-known-seven"
			if good {
				if name == "stream-failure" || name == "pty-known-seven" {
					if !errors.Is(e, guard.ErrAgentExit) {
						t.Fatal("stream status missing", e)
					}
					var terminalStatus *verifiedPTYExit
					if name == "stream-failure" && errors.As(e, &terminalStatus) {
						t.Fatal("finite status inherited PTY process-exit mapping")
					}
				} else if e != nil {
					t.Fatal("valid owner review flow", e)
				}
				patch, e := os.ReadFile(f.patch)
				if e != nil || !bytes.Contains(patch, []byte("deleted file mode 100644")) {
					t.Fatal("review patch missing", e)
				}
				if !strings.Contains(output.String(), "original modes unverified") || pty && !strings.HasPrefix(name, "pty-known-") && !strings.Contains(output.String(), "guest exit status unverified") {
					t.Fatal("status convention missing")
				}
				if strings.HasPrefix(name, "pty-known-") && !strings.Contains(output.String(), "verified agent exit status") {
					t.Fatal("verified terminal status not reported")
				}
			} else {
				if e == nil {
					t.Fatal("unsafe flow published")
				}
				if name == "existing-output" {
					b, _ := os.ReadFile(f.patch)
					if string(b) != "retained" {
						t.Fatal("existing patch changed")
					}
				} else if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
					t.Fatal("failed flow produced patch")
				}
			}
			if name == "pre-cancel" || name == "bad-plan-digest" || name == "existing-output" {
				if calls != 0 {
					t.Fatal("invalid owner input reached runtime")
				}
			} else if calls != 1 {
				t.Fatal("runtime invocation missing")
			}
			if b, e := os.ReadFile(filepath.Join(f.source, "main.txt")); e != nil || string(b) != "before\n" {
				t.Fatal("original source changed")
			}
		})
	}
}

func TestReviewedWorkspaceCLIRejectsUnlockInput(t *testing.T) {
	f := newChangeWorkFixture(t, false, false, false)
	keys := filepath.Join(f.base, "keys")
	key := filepath.Join(keys, "unlock.key")
	if e := run(context.Background(), []string{"vault-init", keys}, nil, &bytes.Buffer{}); e != nil {
		t.Fatal(e)
	}
	if e := run(context.Background(), []string{"keygen", key}, nil, &bytes.Buffer{}); e != nil {
		t.Fatal(e)
	}
	raw, e := vault.KeyFile(key)
	if e != nil || len(raw) != 32 {
		t.Fatal("valid owner key positive control", e)
	}
	clear(raw)
	input := &changesUnreadableInput{}
	for i, prefix := range [][]string{{"--key-file", key}, {"--runtime-state", "synthetic-state", "--key-file", key}} {
		args := append(append([]string{}, prefix...), f.args...)
		e := run(context.Background(), args, input, &bytes.Buffer{})
		if e == nil || i == 0 && !errors.Is(e, vault.Err) {
			t.Fatal("key-bearing work command accepted")
		}
	}
	if input.reads != 0 {
		t.Fatal("unlock input read")
	}
	if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
		t.Fatal("rejected input produced patch")
	}
}

func TestExplicitPodmanOwnerOptionsRejectBeforeInput(t *testing.T) {
	for _, args := range [][]string{
		{"--podman-profile"}, {"--podman-profile", ""},
		{"--podman-profile", "profile", "work-changes-pty"},
		{"--runtime-state", "state", "--podman-profile", "profile", "work-changes"},
		{"--runtime-state", "state", "--podman-profile", "profile", "work-pty"},
		{"--runtime-state", "state", "--podman-profile", "profile", "--key-file", "key", "work-changes-pty"},
		{"--runtime-state", "state", "--runtime-state", "other", "work-changes-pty"},
		{"--runtime-state", "state", "--podman-profile", "profile", "--podman-profile", "other", "work-changes-pty"},
		{"--key-file", "must-not-open", "--podman-profile", "profile", "work-changes-pty"},
	} {
		if e := run(context.Background(), args, rejectingOwnerInput{}, io.Discard); e == nil {
			t.Fatal("unsupported owner option accepted", args)
		}
	}
}

type rejectingOwnerInput struct{}

func (rejectingOwnerInput) Read([]byte) (int, error) {
	panic("invalid owner options reached input")
}

type changesUnreadableInput struct{ reads int }

func (r *changesUnreadableInput) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("input must not be read")
}
