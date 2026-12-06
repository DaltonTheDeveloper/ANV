//go:build linux || darwin

package main

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func authPipeFlags(t *testing.T, f *os.File) int {
	t.Helper()
	raw, e := f.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var flags int
	var fe error
	if e = raw.Control(func(fd uintptr) { flags, fe = unix.FcntlInt(fd, unix.F_GETFL, 0) }); e != nil || fe != nil {
		t.Fatal("native descriptor flags", e, fe)
	}
	return flags
}

func TestAgentAuthImportRestoresFlagsAndOwnedCloseIsIdempotent(t *testing.T) {
	for _, blocking := range []bool{false, true} {
		t.Run(map[bool]string{false: "nonblocking", true: "originally-blocking"}[blocking], func(t *testing.T) {
			testAgentAuthImportRestoresFlags(t, blocking)
		})
	}
}

func testAgentAuthImportRestoresFlags(t *testing.T, blocking bool) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	if blocking {
		raw, e := r.SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		var fe error
		if e = raw.Control(func(fd uintptr) {
			flags, ie := unix.FcntlInt(fd, unix.F_GETFL, 0)
			if ie != nil {
				fe = ie
				return
			}
			_, fe = unix.FcntlInt(fd, unix.F_SETFL, flags&^unix.O_NONBLOCK)
		}); e != nil || fe != nil {
			t.Fatal("synthetic dedicated blocking pipe", e, fe)
		}
	}
	before := authPipeFlags(t, r)
	p, e := openAgentAuthPipe(r)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, e = p.Read(ctx, make([]byte, 1)); e == nil {
		t.Fatal("open pipe read did not cancel")
	}
	if p.Close() != nil || authPipeFlags(t, r) != before {
		t.Fatal("borrowed open-file-description flags not restored")
	}
	// A later descriptor can reuse the owned number. A second Close must never
	// restore or close that different resource.
	other, e := os.Open(os.DevNull)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if p.Close() != nil {
		t.Fatal("owned close not idempotent")
	}
	if _, e = other.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal("second close touched a later descriptor", e)
	}
}

func TestAgentAuthImportOwnedCloseFailureIsSticky(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	p, e := openAgentAuthPipe(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	// No borrowed descriptor remains, and no new file is opened before Close:
	// this tests a sticky owned-close failure without risking descriptor reuse.
	if unix.Close(p.(*nativeAgentAuthPipe).fd) != nil || p.Close() == nil || p.Close() == nil {
		t.Fatal("failed native cleanup was not sticky")
	}
}
