package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func savePreflightPlan(t *testing.T, args []string) (string, string, []byte) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "work.json")
	var output bytes.Buffer
	if e := run(context.Background(), append([]string{"work-plan", file}, args...), workPlanNoRead{}, &output); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(file)
	if e != nil || strings.TrimSpace(output.String()) != workPlanDigest(raw) {
		t.Fatal("saved intent", e)
	}
	return file, workPlanDigest(raw), raw
}

func TestOwnerWorkPlanCurrentInputPreflight(t *testing.T) {
	for _, project := range []bool{false, true} {
		for _, pty := range []bool{false, true} {
			for _, backend := range []string{"docker", "docker-state", "podman"} {
				t.Run(strings.Join([]string{map[bool]string{false: "legacy", true: "signed"}[project], map[bool]string{false: "finite", true: "pty"}[pty], backend}, "/"), func(t *testing.T) {
					f := newChangeWorkFixture(t, project, pty, false)
					state, profile := filepath.Join(f.base, "unopened-state"), filepath.Join(f.base, "unopened-profile")
					args := append([]string(nil), f.args...)
					if backend != "docker" {
						args = append([]string{"--runtime-state", state}, args...)
					}
					if backend == "podman" {
						args = append([]string{"--podman-profile", profile}, args...)
					}
					file, digest, raw := savePreflightPlan(t, args)
					never := func(context.Context, []string, io.Reader, io.Writer) error {
						t.Fatal("preflight entered execution dispatcher")
						return nil
					}
					for repeat := 0; repeat < 2; repeat++ {
						var output bytes.Buffer
						if e := runOwnerWorkPlanUsing(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, &output, never); e != nil || output.String() != ownerWorkPlanCheckMessage {
							t.Fatal("current public preflight", e, output.String())
						}
					}
					var output bytes.Buffer
					if e := run(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, &output); e != nil || output.String() != ownerWorkPlanCheckMessage {
						t.Fatal("actual dispatcher", e)
					}
					if got, e := os.ReadFile(file); e != nil || !bytes.Equal(got, raw) {
						t.Fatal("preflight changed saved intent", e)
					}
					for _, path := range []string{f.patch, state, profile} {
						if _, e := os.Lstat(path); !os.IsNotExist(e) {
							t.Fatal("preflight created/opened runtime input or patch", path, e)
						}
					}
				})
			}
		}
	}
}

func TestOwnerWorkPlanPreflightRefusalsAndNoAuthorityCache(t *testing.T) {
	for _, mutation := range []string{"plan", "baseline", "signer", "existing-output", "missing-output-parent", "digest", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, true, false)
			if mutation == "missing-output-parent" {
				f.patch = filepath.Join(f.base, "new-parent", "review.patch")
				f.args[7] = f.patch
				if e := os.Mkdir(filepath.Dir(f.patch), 0700); e != nil {
					t.Fatal(e)
				}
			}
			file, digest, _ := savePreflightPlan(t, f.args)
			if e := run(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, &bytes.Buffer{}); e != nil {
				t.Fatal("initial current-input positive", e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mutation {
			case "plan":
				if e := os.WriteFile(f.plan, []byte("changed"), 0600); e != nil {
					t.Fatal(e)
				}
			case "baseline":
				if e := os.Chmod(filepath.Join(f.snapshot, "main.txt"), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(f.snapshot, "main.txt"), []byte("changed\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "signer":
				if e := os.WriteFile(f.public, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
					t.Fatal(e)
				}
			case "existing-output":
				if e := os.WriteFile(f.patch, []byte("retained\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing-output-parent":
				if e := os.Remove(filepath.Dir(f.patch)); e != nil {
					t.Fatal(e)
				}
			case "digest":
				digest = strings.Repeat("0", 64)
			case "cancel":
				cancel()
			}
			for _, command := range []string{"work-plan-check", "work-run"} {
				var output bytes.Buffer
				adapter := func(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
					return runWorkChangesUsing(ctx, args, in, out, "", func(context.Context, string, string, map[string][]byte, []string, []string, io.Reader, io.Writer, bool) (map[string][]byte, *int, error) {
						t.Fatal("changed authority reached backend after successful preflight")
						return nil, nil, nil
					})
				}
				if e := runOwnerWorkPlanUsing(ctx, []string{command, file, digest}, workPlanNoRead{}, &output, adapter); e == nil || output.Len() != 0 {
					t.Fatal("changed public input qualified", command, e)
				}
			}
			if mutation == "existing-output" {
				if got, e := os.ReadFile(f.patch); e != nil || string(got) != "retained\n" {
					t.Fatal("preflight changed existing patch", e)
				}
			} else if _, e := os.Lstat(f.patch); !os.IsNotExist(e) {
				t.Fatal("refused preflight produced patch", e)
			}
		})
	}
}

type preflightFailWriter struct{ err error }

func (w preflightFailWriter) Write([]byte) (int, error) { return 0, w.err }

type preflightShortWriter struct{}

func (preflightShortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestOwnerWorkPlanPreflightClosedCommandAndOutput(t *testing.T) {
	f := newChangeWorkFixture(t, false, false, false)
	file, digest, _ := savePreflightPlan(t, f.args)
	sentinel := errors.New("owner output unavailable")
	if e := run(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, preflightFailWriter{sentinel}); e != sentinel {
		t.Fatal("output failure lost", e)
	}
	if e := run(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, preflightShortWriter{}); e != io.ErrShortWrite {
		t.Fatal("short output reported success", e)
	}
	for _, args := range [][]string{
		{"work-plan-check", file}, {"work-plan-check", file, digest, "extra"},
		{"--runtime-state", filepath.Join(f.base, "unused"), "work-plan-check", file, digest},
		{"--runtime-state", filepath.Join(f.base, "unused"), "--podman-profile", filepath.Join(f.base, "profile"), "work-plan-check", file, digest},
		{"--key-file", filepath.Join(f.base, "must-not-open"), "work-plan-check", file, digest},
	} {
		var output bytes.Buffer
		if e := run(context.Background(), args, workPlanNoRead{}, &output); e == nil || output.Len() != 0 {
			t.Fatal("preflight outer option/grammar admitted", args, e)
		}
	}
}
