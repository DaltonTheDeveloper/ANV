package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type workPlanNoRead struct{}

func (workPlanNoRead) Read([]byte) (int, error) { panic("work plan read owner stdin") }

func workPlanDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func syntheticWorkPlanArgs(t *testing.T, command string) []string {
	t.Helper()
	base := t.TempDir()
	args := []string{command, filepath.Join(base, "snapshot"), strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64), filepath.Join(base, "changes.json"), strings.Repeat("c", 64), filepath.Join(base, "new.patch"), "/probe", "public task\nUnicode: λ", "--key-file", "literal guest argument"}
	if strings.HasPrefix(command, "project-") {
		args = append([]string{command, filepath.Join(base, "owner.pub")}, args[1:]...)
	}
	return args
}

func TestOwnerWorkPlanStaticSaveExactDispatch(t *testing.T) {
	for _, command := range []string{"work-changes", "work-changes-pty", "project-work-changes", "project-work-changes-pty"} {
		for _, backend := range []string{"docker", "podman"} {
			t.Run(command+"/"+backend, func(t *testing.T) {
				args := syntheticWorkPlanArgs(t, command)
				if backend == "podman" {
					args = append([]string{"--podman-profile", filepath.Join(t.TempDir(), "profile"), "--runtime-state", filepath.Join(t.TempDir(), "state")}, args...)
				}
				file := filepath.Join(t.TempDir(), "work.json")
				var output bytes.Buffer
				called := 0
				never := func(context.Context, []string, io.Reader, io.Writer) error {
					called++
					return errors.New("must not execute during save")
				}
				if e := runOwnerWorkPlanUsing(context.Background(), append([]string{"work-plan", file}, args...), workPlanNoRead{}, &output, never); e != nil || called != 0 {
					t.Fatal("static plan save", e, called)
				}
				raw, e := os.ReadFile(file)
				if e != nil || output.String() != workPlanDigest(raw)+"\n" {
					t.Fatal("plan digest", e)
				}
				plan, e := decodeOwnerWorkPlan(raw, workPlanDigest(raw))
				if e != nil || !reflect.DeepEqual(plan.Args, args) {
					t.Fatal("exact public args lost", e)
				}
				if e := run(context.Background(), append([]string{"work-plan", file}, args...), workPlanNoRead{}, &bytes.Buffer{}); e == nil {
					t.Fatal("existing plan overwritten")
				}
				sentinel := errors.New("existing dispatcher result")
				input := bytes.NewBufferString("unconsumed terminal input")
				var forwarded bytes.Buffer
				ctx := context.WithValue(context.Background(), struct{}{}, "same context")
				execute := func(received context.Context, got []string, in io.Reader, out io.Writer) error {
					called++
					if received != ctx || !reflect.DeepEqual(got, args) || in != input || out != &forwarded {
						t.Fatal("context, argv or original I/O descriptors replaced")
					}
					return sentinel
				}
				if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, workPlanDigest(raw)}, input, &forwarded, execute); e != sentinel || called != 1 || input.Len() != len("unconsumed terminal input") {
					t.Fatal("exact single reentry", e, called)
				}
				// Repeat intent is not a single-use authorization token. The old
				// dispatcher owns output exclusivity and current authority checks.
				if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, workPlanDigest(raw)}, input, &forwarded, execute); e != sentinel || called != 2 {
					t.Fatal("public intent unexpectedly consumed", e)
				}
			})
		}
	}
}

func TestOwnerWorkPlanClosedGrammarAndBounds(t *testing.T) {
	valid := syntheticWorkPlanArgs(t, "work-changes")
	variants := map[string][]string{
		"nested-save":  append([]string{"work-plan", filepath.Join(t.TempDir(), "nested")}, valid...),
		"nested-run":   {"work-run", filepath.Join(t.TempDir(), "nested"), strings.Repeat("a", 64)},
		"nested-check": {"work-plan-check", filepath.Join(t.TempDir(), "nested"), strings.Repeat("a", 64)},
		"recovery":     {"work-recover", "sha256:" + strings.Repeat("a", 64), strings.Repeat("b", 32)},
		"owner-key":    append([]string{"--key-file", filepath.Join(t.TempDir(), "never.key")}, valid...),
		"network":      append([]string{"--network", "bridge"}, valid...),
		"unknown":      append([]string{"--agent-auth", "never"}, valid...),
		"profile-only": append([]string{"--podman-profile", filepath.Join(t.TempDir(), "profile")}, valid...),
		"state-twice":  append([]string{"--runtime-state", filepath.Join(t.TempDir(), "one"), "--runtime-state", filepath.Join(t.TempDir(), "two")}, valid...),
		"profile-twice": append([]string{"--runtime-state", filepath.Join(t.TempDir(), "state"), "--podman-profile", filepath.Join(t.TempDir(), "one"),
			"--podman-profile", filepath.Join(t.TempDir(), "two")}, valid...),
	}
	for _, index := range []int{1, 4, 6} {
		args := append([]string(nil), valid...)
		args[index] = "relative-owner-path"
		variants["relative-"+string(rune('0'+index))] = args
	}
	for name, index := range map[string]int{"snapshot-digest": 2, "image": 3, "change-digest": 5, "program": 7} {
		args := append([]string(nil), valid...)
		args[index] = "bad"
		variants[name] = args
	}
	for _, value := range []string{"bad\x00arg", string([]byte{255})} {
		variants["encoding-"+hex.EncodeToString([]byte(value))] = append(append([]string(nil), valid...), value)
	}
	variants["too-many-argv"] = append(append([]string(nil), valid[:8]...), make([]string, 128)...)
	variants["too-many-bytes"] = append(append([]string(nil), valid[:8]...), strings.Repeat("x", 16384))
	for name, args := range variants {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "refused.json")
			if e := run(context.Background(), append([]string{"work-plan", file}, args...), workPlanNoRead{}, &bytes.Buffer{}); e == nil {
				t.Fatal("unsafe public plan accepted")
			}
			if _, e := os.Stat(file); !os.IsNotExist(e) {
				t.Fatal("invalid save produced output")
			}
		})
	}
	boundary := append(append([]string(nil), valid[:8]...), strings.Repeat("x", 16384-len(valid[7])))
	if _, e := encodeOwnerWorkPlan(boundary); e != nil {
		t.Fatal("exact old argv byte bound rejected", e)
	}
	boundary = append(append([]string(nil), valid[:8]...), make([]string, 127)...)
	if _, e := encodeOwnerWorkPlan(boundary); e != nil {
		t.Fatal("exact old argv count bound rejected", e)
	}
}

func TestOwnerWorkPlanCanonicalDigestAndReadRefusals(t *testing.T) {
	args := syntheticWorkPlanArgs(t, "work-changes")
	raw, e := encodeOwnerWorkPlan(args)
	if e != nil {
		t.Fatal(e)
	}
	variants := [][]byte{append([]byte(" "), raw...), append(append([]byte(nil), raw...), '\n'), append(append([]byte(nil), raw...), []byte("{}")...),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"extra":true`), 1),
		bytes.Replace(raw, []byte(workPlanKind), []byte("trusted-secret-approval"), 1),
		bytes.Repeat([]byte{'x'}, workPlanLimit+1)}
	for i, variant := range variants {
		if _, e := decodeOwnerWorkPlan(variant, workPlanDigest(variant)); e == nil {
			t.Fatal("noncanonical/foreign plan accepted", i)
		}
	}
	for _, expected := range []string{"", strings.Repeat("f", 64), strings.ToUpper(workPlanDigest(raw))} {
		if _, e := decodeOwnerWorkPlan(raw, expected); e == nil {
			t.Fatal("external digest binding missing")
		}
	}
	file := filepath.Join(t.TempDir(), "plan.json")
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	called := false
	never := func(context.Context, []string, io.Reader, io.Writer) error { called = true; return nil }
	for _, invocation := range [][]string{{"work-run", file, strings.Repeat("f", 64)}, {"work-run", file, workPlanDigest(raw), "--runtime-state", "override"}, {"other", file, workPlanDigest(raw)}} {
		if e := runOwnerWorkPlanUsing(context.Background(), invocation, workPlanNoRead{}, &bytes.Buffer{}, never); e == nil || called {
			t.Fatal("invalid load dispatched")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, workPlanDigest(raw)}, workPlanNoRead{}, &bytes.Buffer{}, never); e == nil || called {
		t.Fatal("cancelled load dispatched")
	}
	link := filepath.Join(t.TempDir(), "linked.json")
	if e := os.Link(file, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readOwnerWorkPlan(file); e == nil {
		t.Fatal("hardlinked work plan accepted")
	}
}

func TestOwnerWorkPlanRevalidatesCurrentChangeAuthority(t *testing.T) {
	for _, mutation := range []string{"snapshot", "changes", "signer", "existing-output"} {
		t.Run(mutation, func(t *testing.T) {
			fixture := newChangeWorkFixture(t, true, false, false)
			file := filepath.Join(t.TempDir(), "work.json")
			var output bytes.Buffer
			if e := run(context.Background(), append([]string{"work-plan", file}, fixture.args...), workPlanNoRead{}, &output); e != nil {
				t.Fatal(e)
			}
			switch mutation {
			case "snapshot":
				name := filepath.Join(fixture.snapshot, "main.txt")
				if os.Chmod(name, 0600) != nil || os.WriteFile(name, []byte("changed\n"), 0600) != nil {
					t.Fatal("snapshot mutation")
				}
			case "changes":
				if os.WriteFile(fixture.plan, []byte("{}"), 0600) != nil {
					t.Fatal("plan mutation")
				}
			case "signer":
				if os.WriteFile(fixture.public, bytes.Repeat([]byte{1}, 32), 0600) != nil {
					t.Fatal("signer mutation")
				}
			case "existing-output":
				if os.WriteFile(fixture.patch, []byte("retained\n"), 0600) != nil {
					t.Fatal("patch mutation")
				}
			}
			called := false
			adapter := func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
				return runWorkChangesUsing(ctx, args, in, out, "", func(context.Context, string, string, map[string][]byte, []string, []string, io.Reader, io.Writer, bool) (map[string][]byte, *int, error) {
					called = true
					return nil, nil, errors.New("must not reach backend")
				})
			}
			e := runOwnerWorkPlanUsing(context.Background(), []string{"work-run", file, strings.TrimSpace(output.String())}, workPlanNoRead{}, &bytes.Buffer{}, adapter)
			if e == nil || called {
				t.Fatal("saved intent bypassed current authority", e)
			}
			if mutation == "existing-output" {
				if got, _ := os.ReadFile(fixture.patch); string(got) != "retained\n" {
					t.Fatal("existing patch changed")
				}
			} else if _, e := os.Stat(fixture.patch); !os.IsNotExist(e) {
				t.Fatal("refusal created patch")
			}
		})
	}
}

func TestOwnerWorkPlanNoOuterKeyOrRuntimeOverrides(t *testing.T) {
	for _, args := range [][]string{
		{"--key-file", "must-not-open", "work-run", "never", strings.Repeat("a", 64)},
		{"--key-file", "must-not-open", "work-plan", "never"},
		{"--runtime-state", filepath.Join(t.TempDir(), "state"), "work-run", "never", strings.Repeat("a", 64)},
		{"--runtime-state", filepath.Join(t.TempDir(), "state"), "--podman-profile", filepath.Join(t.TempDir(), "profile"), "work-run", "never", strings.Repeat("a", 64)},
	} {
		if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("outer override admitted")
		}
	}
	// Confirm the serialized schema contains no hidden environment or key field.
	raw, _ := encodeOwnerWorkPlan(syntheticWorkPlanArgs(t, "work-changes"))
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != 3 {
		t.Fatal("public schema grew")
	}
}
