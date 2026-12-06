package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

type finiteOutputWriter func([]byte) (int, error)

func (write finiteOutputWriter) Write(p []byte) (int, error) { return write(p) }

func TestPodmanFiniteOutputPublication(t *testing.T) {
	for _, mode := range []string{"success", "stdout-error", "stdout-short", "stdout-partial-error", "stderr-error", "stderr-short", "stderr-partial-error", "precancel", "cancel-after-stdout", "cancel-after-stderr"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var stdout, stderr bytes.Buffer
			var order []string
			failure := errors.New("synthetic owner output failure")
			writer := func(name string, target *bytes.Buffer) io.Writer {
				return finiteOutputWriter(func(p []byte) (int, error) {
					order = append(order, name)
					if mode == name+"-error" {
						return 0, failure
					}
					if mode == name+"-short" {
						return target.Write(p[:1])
					}
					if mode == name+"-partial-error" {
						target.Write(p[:1])
						return 1, failure
					}
					if mode == "cancel-after-"+name {
						cancel()
					}
					return target.Write(p)
				})
			}
			if mode == "precancel" {
				cancel()
			}
			r := guard.PodmanFiniteWorkResult{Files: map[string][]byte{"a": []byte("after\n")}, Stdout: []byte("guest stdout\n"), Stderr: []byte("guest stderr\n"), ExitCode: 7}
			files, status, e := publishPodmanFiniteOutput(ctx, writer("stdout", &stdout), writer("stderr", &stderr), r)
			if mode == "success" {
				if e != nil || status == nil || *status != 7 || !bytes.Equal(files["a"], r.Files["a"]) || stdout.String() != string(r.Stdout) || stderr.String() != string(r.Stderr) || len(order) != 2 || order[0] != "stdout" || order[1] != "stderr" {
					t.Fatal("finite output or verified result lost", e)
				}
				return
			}
			if e == nil || files != nil || status != nil {
				t.Fatal("failed publication returned usable result", files, status, e)
			}
			if mode == "precancel" && (stdout.Len() != 0 || stderr.Len() != 0) || mode == "cancel-after-stdout" && stderr.Len() != 0 {
				t.Fatal("cancelled publication wrote a later stream")
			}
		})
	}
}

func TestPodmanFiniteEmptyOutputAndNoOwnerInputRead(t *testing.T) {
	files := map[string][]byte{"a": {}}
	noWrites := finiteOutputWriter(func([]byte) (int, error) { panic("empty output reached owner writer") })
	got, status, e := publishPodmanFiniteOutput(context.Background(), noWrites, noWrites, guard.PodmanFiniteWorkResult{Files: files})
	if e != nil || status == nil || *status != 0 || got == nil {
		t.Fatal("empty captured output lost finite result", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, status, e = invokePodmanChangesWork("not-opened")(ctx, "not-opened", "not-opened", files, []string{"a"}, []string{"/bin/true"}, rejectingOwnerInput{}, noWrites, false)
	if e == nil || got != nil || status != nil {
		t.Fatal("cancelled finite adapter returned a result")
	}
}

func TestPodmanFiniteAuthorityRefusalWithholdsPatchAfterGuestOutput(t *testing.T) {
	for _, authority := range []string{"plan", "signer"} {
		t.Run(authority, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			work := func(ctx context.Context, _, _ string, files map[string][]byte, _, _ []string, _ io.Reader, out io.Writer, _ bool) (map[string][]byte, *int, error) {
				path := f.plan
				if authority == "signer" {
					path = f.public
				}
				if e := os.WriteFile(path, []byte("changed-owner-authority"), 0600); e != nil {
					t.Fatal(e)
				}
				return publishPodmanFiniteOutput(ctx, out, io.Discard, guard.PodmanFiniteWorkResult{Files: files, Stdout: []byte("untrusted guest output\n")})
			}
			var out bytes.Buffer
			e := runWorkChangesUsing(context.Background(), f.args, rejectingOwnerInput{}, &out, "state", work)
			if e == nil || out.String() != "untrusted guest output\n" {
				t.Fatal("post-run owner authority/output distinction lost", e)
			}
			if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
				t.Fatal("changed owner authority exported a patch")
			}
		})
	}
}

func TestPodmanFiniteOutputFailureWithholdsReviewPatch(t *testing.T) {
	f := newChangeWorkFixture(t, true, false, false)
	failure := errors.New("synthetic broken output")
	work := func(ctx context.Context, _, _ string, files map[string][]byte, _, _ []string, _ io.Reader, out io.Writer, pty bool) (map[string][]byte, *int, error) {
		if pty {
			t.Fatal("finite command dispatched as PTY")
		}
		return publishPodmanFiniteOutput(ctx, out, io.Discard, guard.PodmanFiniteWorkResult{Files: files, Stdout: []byte("guest output\n")})
	}
	e := runWorkChangesUsing(context.Background(), f.args, rejectingOwnerInput{}, finiteOutputWriter(func([]byte) (int, error) { return 0, failure }), "state", work)
	if !errors.Is(e, failure) {
		t.Fatal("publication failure lost", e)
	}
	if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
		t.Fatal("publication failure exported a review patch")
	}
}
