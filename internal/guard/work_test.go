package guard

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

func TestWorkArchiveRefusesEscape(t *testing.T) {
	for _, p := range []string{"../escape", "/absolute", "a/../../b", ".env", ".git/config", "a//b", "a\\b", ".anv-home/key"} {
		if _, e := workArchive(map[string][]byte{p: []byte("synthetic\n")}); e == nil {
			t.Fatal("unsafe archive path accepted")
		}
	}
}
func TestWorkFileRefusesArchiveAttacks(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo", "escape", "extra", "oversize", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			w := tar.NewWriter(&b)
			h := &tar.Header{Name: "file.txt", Typeflag: tar.TypeReg, Mode: 0600, Size: 0}
			switch kind {
			case "symlink":
				h.Typeflag = tar.TypeSymlink
				h.Linkname = "/owner/key"
			case "hardlink":
				h.Typeflag = tar.TypeLink
				h.Linkname = "/owner/key"
			case "fifo":
				h.Typeflag = tar.TypeFifo
			case "escape":
				h.Name = "../file.txt"
			case "oversize":
				h.Size = workFileLimit + 1
			}
			if e := w.WriteHeader(h); e != nil {
				t.Fatal(e)
			}
			if h.Size > 0 {
				w.Write(make([]byte, h.Size))
			}
			if kind == "extra" {
				w.WriteHeader(&tar.Header{Name: "extra", Typeflag: tar.TypeReg})
			}
			w.Close()
			if kind == "trailing" {
				b.WriteString("untrusted tail")
			}
			if _, e := workFile(b.Bytes(), "file.txt"); e == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
}
func TestWorkFileEmptyAndText(t *testing.T) {
	for _, text := range []string{"", "synthetic\n"} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		w.WriteHeader(&tar.Header{Name: "file.txt", Typeflag: tar.TypeReg, Size: int64(len(text))})
		w.Write([]byte(text))
		w.Close()
		got, e := workFile(b.Bytes(), "file.txt")
		if e != nil || string(got) != text {
			t.Fatal("valid archive refused")
		}
	}
}
func TestBoundedDockerArchiveCapture(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "oversize")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	f.Write(make([]byte, 8192))
	f.Seek(0, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &boundedBuffer{limit: 4096, cancel: cancel}
	if _, e = io.Copy(b, f); e == nil || !b.exceeded || len(b.Bytes()) > 4096 || ctx.Err() == nil {
		t.Fatal("archive capture bypassed bound")
	}
}

func TestWorkspaceMountSourceIsGenerated(t *testing.T) {
	good := "anv-work-" + strings.Repeat("a", 32)
	a, e := workArgs("sha256:"+strings.Repeat("b", 64), good)
	if e != nil {
		t.Fatal(e)
	}
	joined := strings.Join(a, " ")
	if !strings.Contains(joined, "type=volume,source="+good+",target=/work,volume-nocopy") || strings.Contains(joined, "type=bind") || !strings.Contains(joined, "--read-only") {
		t.Fatal("invalid workspace mount profile")
	}
	for _, name := range []string{"/home/owner/repo", "anv-work-../owner", "anv-work-" + strings.Repeat("a", 33), "other-volume"} {
		if _, e = workArgs("sha256:"+strings.Repeat("b", 64), name); e == nil {
			t.Fatal("non-generated volume name accepted")
		}
	}
}
