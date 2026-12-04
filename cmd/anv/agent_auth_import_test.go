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
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func authImportDestination(t *testing.T) string {
	t.Helper()
	owner := filepath.Join(t.TempDir(), "owner")
	if e := securefs.MkdirPrivate(owner); e != nil {
		t.Fatal(e)
	}
	return filepath.Join(owner, "dedicated-provider.key")
}

func authImportArgs(name string) []string {
	return []string{"agent-auth-import", name, "--stdin", "--separate-limited-account"}
}

func authImportFromPipe(t *testing.T, ctx context.Context, args []string, raw []byte, output io.Writer) error {
	t.Helper()
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = w.Write(raw)
		_ = w.Close()
	}()
	e = run(ctx, args, r, output)
	_ = r.Close()
	_ = w.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("synthetic input writer did not terminate")
	}
	return e
}

func TestAgentAuthImportNativePrivateDigestAndLineEndings(t *testing.T) {
	token := []byte("sk-synthetic-dedicated-limited-account-only")
	for _, ending := range []string{"", "\n", "\r\n"} {
		t.Run(ending, func(t *testing.T) {
			name := authImportDestination(t)
			var output bytes.Buffer
			if e := authImportFromPipe(t, context.Background(), authImportArgs(name), append(append([]byte{}, token...), ending...), &output); e != nil {
				t.Fatal("native pipe import", e)
			}
			stored, e := readOnlineAgentFile(name, agentAuthLimit)
			if e != nil {
				t.Fatal("native private identity/ACL readback", e)
			}
			defer clear(stored.raw)
			if !bytes.Equal(stored.raw, token) || output.String() != onlineTestDigest(token)+"\n" || stored.digest != onlineTestDigest(token) {
				t.Fatal("exact private bytes and digest-only output")
			}
			before := append([]byte{}, stored.raw...)
			output.Reset()
			if e := run(context.Background(), authImportArgs(name), workPlanNoRead{}, &output); e == nil || output.Len() != 0 {
				t.Fatal("existing file must refuse before consuming input")
			}
			after, e := os.ReadFile(name)
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("existing original changed")
			}
		})
	}
}

func TestAgentAuthImportBoundedFormatBeforeCreate(t *testing.T) {
	for _, raw := range []string{"", "sk-tiny", "key-document", `{"kind":"anv-vault-key","key":"synthetic"}`, "sk-synthetic\n\n", "sk-synthetic\r", " sk-synthetic", "sk-synthetic\x00", "sk-synthetic\nextra", "sk-" + strings.Repeat("a", agentAuthLimit-2), strings.Repeat("a", 128*1024)} {
		t.Run(onlineTestDigest([]byte(raw))[:8], func(t *testing.T) {
			name := authImportDestination(t)
			var output bytes.Buffer
			if e := authImportFromPipe(t, context.Background(), authImportArgs(name), []byte(raw), &output); e == nil || output.Len() != 0 {
				t.Fatal("invalid input accepted or printed")
			}
			if _, e := os.Lstat(name); !os.IsNotExist(e) {
				t.Fatal("invalid input created a destination")
			}
		})
	}
	name := authImportDestination(t)
	token := []byte("sk-" + strings.Repeat("a", agentAuthLimit-3))
	if e := authImportFromPipe(t, context.Background(), authImportArgs(name), append(token, '\r', '\n'), &bytes.Buffer{}); e != nil {
		t.Fatal("maximum key plus optional CRLF", e)
	}
}

func TestAgentAuthImportClosedGrammarAndNativePipeOnly(t *testing.T) {
	name := authImportDestination(t)
	good := authImportArgs(name)
	for _, args := range [][]string{good[:3], append(append([]string{}, good...), "extra"), {good[0], name, "--key", "sk-do-not-consume"}, {good[0], name, "--stdin", "--use-project-key"}, {good[0], "relative.key", good[2], good[3]}} {
		if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("open command grammar")
		}
	}
	if e := run(context.Background(), good, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
		t.Fatal("arbitrary blocking Reader accepted")
	}
	f, e := os.CreateTemp(t.TempDir(), "regular-input")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString("sk-synthetic-regular-file"); e != nil {
		t.Fatal(e)
	}
	_, _ = f.Seek(0, io.SeekStart)
	if e = run(context.Background(), good, f, &bytes.Buffer{}); e == nil {
		t.Fatal("regular stdin accepted")
	}
	device, e := os.Open(os.DevNull)
	if e != nil {
		t.Fatal(e)
	}
	defer device.Close()
	if e = run(context.Background(), good, device, &bytes.Buffer{}); e == nil {
		t.Fatal("character device stdin accepted")
	}
	if _, e = os.Lstat(name); !os.IsNotExist(e) {
		t.Fatal("refused input created a destination")
	}
}

func TestAgentAuthImportRequiresEOFAndCancellationDoesNotOwnStdin(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty-open-writer", true: "valid-key-open-writer"}[buffered], func(t *testing.T) {
			name := authImportDestination(t)
			r, w, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			defer w.Close()
			if buffered {
				if _, e = w.Write([]byte("sk-synthetic-not-yet-EOF")); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
			defer cancel()
			var output bytes.Buffer
			started := time.Now()
			if e = run(ctx, authImportArgs(name), r, &output); e == nil || output.Len() != 0 || time.Since(started) > 2*time.Second {
				t.Fatal("stalled pipe did not refuse bounded cancellation")
			}
			if _, e = os.Lstat(name); !os.IsNotExist(e) {
				t.Fatal("non-EOF input created a credential")
			}
			// The owned input reference is gone. The caller's actual descriptor
			// remains open and usable after ordinary cancellation.
			if _, e = w.Write([]byte("still-open")); e != nil {
				t.Fatal("caller stdin closed", e)
			}
			got := make([]byte, len("still-open"))
			if _, e = io.ReadFull(r, got); e != nil || string(got) != "still-open" {
				t.Fatal("caller stdin unusable", e)
			}
		})
	}
}

func TestAgentAuthImportOwnerGeometryRetainsOriginals(t *testing.T) {
	for _, mode := range []string{"symlink", "hardlink", "private-parent-link", "broad-parent", "missing-parent"} {
		t.Run(mode, func(t *testing.T) {
			name := authImportDestination(t)
			original := filepath.Join(filepath.Dir(name), "original")
			writeOnlineFixture(t, original, []byte("retained synthetic original"))
			switch mode {
			case "symlink":
				if e := os.Symlink(original, name); e != nil {
					t.Skip("native owner cannot create a symlink")
				}
			case "hardlink":
				if e := os.Link(original, name); e != nil {
					t.Skip("native filesystem cannot create a hardlink")
				}
			case "private-parent-link":
				alias := filepath.Join(filepath.Dir(filepath.Dir(name)), "parent-link")
				if e := os.Symlink(filepath.Dir(name), alias); e != nil {
					t.Skip("native owner cannot create a directory symlink")
				}
				name = filepath.Join(alias, "new.key")
			case "broad-parent":
				broad := filepath.Join(t.TempDir(), "not-private")
				if e := os.Mkdir(broad, 0755); e != nil {
					t.Fatal(e)
				}
				name = filepath.Join(broad, "new.key")
			case "missing-parent":
				name = filepath.Join(filepath.Dir(name), "missing", "new.key")
			}
			var output bytes.Buffer
			if e := run(context.Background(), authImportArgs(name), workPlanNoRead{}, &output); e == nil || output.Len() != 0 {
				t.Fatal("unsafe owner geometry did not refuse before input")
			}
			after, e := os.ReadFile(original)
			if e != nil || string(after) != "retained synthetic original" {
				t.Fatal("original changed")
			}
		})
	}
}

type agentAuthFailedOutput struct{}

func (agentAuthFailedOutput) Write([]byte) (int, error) {
	return 0, errors.New("synthetic output failure")
}

func TestAgentAuthImportFailedDigestOutputRetainsPrivateFile(t *testing.T) {
	name := authImportDestination(t)
	token := []byte("sk-synthetic-output-failure")
	if e := authImportFromPipe(t, context.Background(), authImportArgs(name), token, agentAuthFailedOutput{}); e == nil {
		t.Fatal("failed output reported success")
	}
	stored, e := readOnlineAgentFile(name, agentAuthLimit)
	if e != nil || !bytes.Equal(stored.raw, token) {
		t.Fatal("private published original not retained")
	}
	clear(stored.raw)
}

func TestAgentAuthImportOwnedReferenceSurvivesBorrowedClose(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	p, e := openAgentAuthPipe(r)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	other, e := os.Open(os.DevNull)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if _, e = w.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	_ = w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := make([]byte, 1)
	if n, re := p.Read(ctx, got); re != nil || n != 1 || got[0] != 'x' {
		t.Fatal("owned reference redirected after borrowed close", n, re)
	}
	if _, re := p.Read(ctx, got); re != io.EOF {
		t.Fatal("real read-zero EOF not observed", re)
	}
	if p.Close() != nil || p.Close() != nil {
		t.Fatal("owned close/idempotence")
	}
	if _, e = other.Read(got); e != io.EOF {
		t.Fatal("restore/close touched reused borrowed number", e)
	}
}
