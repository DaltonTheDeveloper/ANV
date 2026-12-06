package stage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func reviewedSnapshot(t *testing.T, files map[string][]byte) (*Snapshot, string) {
	t.Helper()
	base := t.TempDir()
	source, snapshot := filepath.Join(base, "source"), filepath.Join(base, "snapshot")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	names := []string{}
	for name, raw := range files {
		p := filepath.Join(source, filepath.FromSlash(name))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	digest, e := Create(source, snapshot, names)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(snapshot, func(p string, d fs.DirEntry, e error) error {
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
	s, e := Load(snapshot, digest)
	if e != nil {
		t.Fatal(e)
	}
	return s, source
}

func reviewedPlan(t *testing.T, s *Snapshot, create, remove []string) *ChangePlan {
	t.Helper()
	raw, e := s.NewChangePlan(create, remove)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.LoadChangePlan(raw, digest(raw))
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestReviewedChangePlanAuthorityAndAliases(t *testing.T) {
	s, _ := reviewedSnapshot(t, map[string][]byte{"hello.txt": []byte("before\n"), ".anv": []byte("KEY=anv://KEY\n")})
	for name, paths := range map[string][]string{
		"existing": {"hello.txt"}, "duplicate": {"new.txt", "new.txt"}, "parent-case-alias": {"Src/a", "src/b"},
		"leaf-case-alias": {"Hello.txt"}, "file-parent": {"hello.txt/child"}, "new-file-parent": {"new", "new/file"},
		"device": {"con.txt"}, "device-port": {"LPT1.log"}, "trailing-dot": {"dir./new"},
		"hidden": {".env"}, "public-refs": {".anv"}, "reserved": {manifestName}, "traversal": {"../new"},
		"reserved-lower": {"anv-manifest.json"}, "reserved-mixed": {"ANV-manifest.JSON"}, "attestation-alias": {"anv-projection.SIG"},
		"reserved-parent": {"ANV-MANIFEST.json/child"}, "reserved-parent-case": {"anv-manifest.JSON/child"}, "attestation-parent": {"anv-projection.sig/child"},
		"deep": {strings.Repeat("dir/", 32) + "file"}, "component-length": {strings.Repeat("a", 256)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := s.NewChangePlan(paths, nil); e == nil {
				t.Fatal("unsafe creation authority accepted")
			}
		})
	}
	for _, remove := range [][]string{{"unknown"}, {".anv"}, {"hello.txt", "hello.txt"}} {
		if _, e := s.NewChangePlan(nil, remove); e == nil {
			t.Fatal("unsafe deletion authority accepted")
		}
	}
	valid, e := s.NewChangePlan([]string{"new.txt"}, []string{"hello.txt"})
	if e != nil {
		t.Fatal(e)
	}
	var model changeManifest
	if json.Unmarshal(valid, &model) != nil {
		t.Fatal("plan JSON")
	}
	for name, mutate := range map[string]func(*changeManifest){
		"version": func(m *changeManifest) { m.Version = 2 }, "snapshot": func(m *changeManifest) { m.Snapshot = strings.Repeat("0", 64) },
		"mode": func(m *changeManifest) { m.ModeConvention = "inferred-native" }, "null-create": func(m *changeManifest) { m.Create = nil },
		"null-delete": func(m *changeManifest) { m.Delete = nil },
	} {
		t.Run(name, func(t *testing.T) {
			m := model
			mutate(&m)
			raw, _ := json.Marshal(m)
			if _, e := s.LoadChangePlan(raw, digest(raw)); e == nil {
				t.Fatal("malformed plan accepted")
			}
		})
	}
	for _, raw := range [][]byte{append(bytes.Clone(valid), '\n'), append(bytes.Clone(valid), []byte("{}")...),
		[]byte(strings.TrimSuffix(string(valid), "}") + `,"unknown":true}`), []byte(strings.TrimSuffix(string(valid), "}") + `,"version":1}`), bytes.Repeat([]byte{' '}, changePlanLimit+1)} {
		if _, e := s.LoadChangePlan(raw, digest(raw)); e == nil {
			t.Fatal("noncanonical/bounded plan accepted")
		}
	}
	if _, e := s.LoadChangePlan(valid, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong owner digest accepted")
	}
	other, _ := reviewedSnapshot(t, map[string][]byte{"hello.txt": []byte("different\n")})
	if _, e := other.LoadChangePlan(valid, digest(valid)); e == nil {
		t.Fatal("cross-snapshot authority accepted")
	}
}

func TestReviewedChangesGitRoundTripAndEmptyPresence(t *testing.T) {
	before := map[string][]byte{"edit.txt": []byte("before\n"), "remove.txt": []byte("remove\n"), "empty-delete.txt": {}}
	s, source := reviewedSnapshot(t, before)
	p := reviewedPlan(t, s, []string{"created/hello.txt", "empty-new.txt", "optional.txt"}, []string{"remove.txt", "empty-delete.txt"})
	after := map[string][]byte{"edit.txt": []byte("after\n"), "created/hello.txt": []byte("created\n"), "empty-new.txt": nil}
	patch, e := s.PatchChanges(p, after)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := s.Patch(after); e == nil {
		t.Fatal("legacy patch unexpectedly permits create/delete")
	}
	if empty, e := s.PatchChanges(p, s.Files()); e != nil || len(empty) != 0 {
		t.Fatal("permissions forced a change")
	}
	git, e := exec.LookPath("git")
	if e != nil {
		t.Fatal("Git required for text-patch interoperability")
	}
	copyDir := t.TempDir()
	hooks := t.TempDir()
	for name, raw := range before {
		if e := os.WriteFile(filepath.Join(copyDir, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	command := func(input []byte, args ...string) {
		t.Helper()
		c := exec.Command(git, append([]string{"-c", "core.hooksPath=" + hooks}, args...)...)
		c.Dir = copyDir
		for _, value := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(value), "GIT_") {
				c.Env = append(c.Env, value)
			}
		}
		c.Env = append(c.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		c.Stdin = bytes.NewReader(input)
		if out, e := c.CombinedOutput(); e != nil {
			t.Fatalf("Git %v: %v %s", args, e, out)
		}
	}
	command(nil, "init", "--template=", "-q")
	command(patch, "apply", "--check", "-")
	command(patch, "apply", "-")
	got := map[string][]byte{}
	if e := filepath.WalkDir(copyDir, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Name() == ".git" && d.IsDir() {
			return fs.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		name, e := filepath.Rel(copyDir, p)
		if e != nil {
			return e
		}
		raw, e := os.ReadFile(p)
		if e == nil {
			got[filepath.ToSlash(name)] = raw
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
	if len(got) != len(after) {
		t.Fatalf("whole expected tree differs: %v", got)
	}
	for name, raw := range after {
		if b, ok := got[name]; !ok || !bytes.Equal(b, raw) {
			t.Fatal("created/edited/empty bytes differ", name)
		}
	}
	for name, raw := range before {
		b, e := os.ReadFile(filepath.Join(source, name))
		if e != nil || !bytes.Equal(b, raw) {
			t.Fatal("original changed")
		}
	}
	all := reviewedPlan(t, s, nil, []string{"edit.txt", "remove.txt", "empty-delete.txt"})
	deleted, e := s.PatchChanges(all, nil)
	if e != nil || len(deleted) == 0 {
		t.Fatal("all-authorized deletion rejected")
	}
	emptyRoot := t.TempDir()
	manual, e := s.ExportChanges(all, emptyRoot)
	if e != nil || !bytes.Equal(deleted, manual) {
		t.Fatal("empty edited root differs", e)
	}
	if _, e := s.ExportChanges(all, filepath.Join(emptyRoot, "missing")); e == nil {
		t.Fatal("missing edited tree became deletion authority")
	}
	present := s.Files()
	present["empty-delete.txt"] = nil
	if patch, e := s.PatchChanges(all, present); e != nil || len(patch) != 0 {
		t.Fatal("empty present file became absent")
	}
}

func TestReviewedChangesManualRefusals(t *testing.T) {
	for _, kind := range []string{"extra-file", "extra-directory", "directory-candidate", "binary", "unterminated", "oversize", "missing-unapproved", "symlink", "hardlink", "parent-link", "literal-refs"} {
		t.Run(kind, func(t *testing.T) {
			s, source := reviewedSnapshot(t, map[string][]byte{"hello.txt": []byte("before\n"), ".anv": []byte("KEY=anv://KEY\n")})
			p := reviewedPlan(t, s, []string{"added.txt", "new/child.txt"}, nil)
			modified := t.TempDir()
			for name, raw := range s.Files() {
				if e := os.WriteFile(filepath.Join(modified, name), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := s.ExportChanges(p, modified); e != nil {
				t.Fatal("positive prelude", e)
			}
			target := filepath.Join(modified, "hello.txt")
			switch kind {
			case "extra-file":
				if e := os.WriteFile(filepath.Join(modified, "unreviewed"), []byte("extra\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "extra-directory":
				if e := os.Mkdir(filepath.Join(modified, "unreviewed"), 0700); e != nil {
					t.Fatal(e)
				}
			case "directory-candidate":
				if e := os.Mkdir(filepath.Join(modified, "added.txt"), 0700); e != nil {
					t.Fatal(e)
				}
			case "binary":
				if e := os.WriteFile(target, []byte("bad\x00\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "unterminated":
				if e := os.WriteFile(target, []byte("bad"), 0600); e != nil {
					t.Fatal(e)
				}
			case "oversize":
				if e := os.WriteFile(target, bytes.Repeat([]byte{'\n'}, maxFile+1), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing-unapproved":
				if e := os.Remove(target); e != nil {
					t.Fatal(e)
				}
			case "literal-refs":
				if e := os.WriteFile(filepath.Join(modified, ".anv"), []byte("KEY=synthetic-value\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink", "hardlink":
				if e := os.Remove(target); e != nil {
					t.Fatal(e)
				}
				var e error
				if kind == "symlink" {
					e = os.Symlink(filepath.Join(source, "hello.txt"), target)
				} else {
					e = os.Link(filepath.Join(source, "hello.txt"), target)
				}
				if e != nil {
					t.Skip("native link fixture unavailable", e)
				}
			case "parent-link":
				if e := os.Symlink(source, filepath.Join(modified, "new")); e != nil {
					t.Skip("native symlink fixture unavailable", e)
				}
			}
			if raw, e := s.ExportChanges(p, modified); e == nil || len(raw) != 0 {
				t.Fatal("unsafe edited copy produced patch")
			}
		})
	}
	s, _ := reviewedSnapshot(t, map[string][]byte{"hello.txt": []byte("before\n")})
	names := []string{}
	edits := s.Files()
	for i := 0; i < 17; i++ {
		p := fmt.Sprintf("f%02d", i)
		names = append(names, p)
		edits[p] = bytes.Repeat([]byte{'\n'}, maxFile)
	}
	p := reviewedPlan(t, s, names, nil)
	if _, e := s.PatchChanges(p, edits); e == nil {
		t.Fatal("aggregate export cap ignored")
	}
}
