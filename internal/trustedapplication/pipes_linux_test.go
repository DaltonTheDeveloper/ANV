//go:build linux

package trustedapplication

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"testing"
	"time"
)

// pipe2 without NONBLOCK + NewFile deliberately models inherited SSH stdio,
// unlike os.Pipe's already-pollable descriptors or Go io.Pipe.
func inheritedPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	var fds [2]int
	if unix.Pipe2(fds[:], unix.O_CLOEXEC) != nil {
		t.Fatal("own raw pipe")
	}
	return os.NewFile(uintptr(fds[0]), "owned-inherited-read"), os.NewFile(uintptr(fds[1]), "owned-inherited-write")
}
func pipeFlags(t *testing.T, f *os.File) int {
	t.Helper()
	raw, e := f.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var flags int
	var fe error
	if raw.Control(func(fd uintptr) { flags, fe = unix.FcntlInt(fd, unix.F_GETFL, 0) }) != nil || fe != nil {
		t.Fatal("pipe flags")
	}
	return flags
}
func TestApplicationInheritedPipeReadCancellation(t *testing.T) {
	r, w := inheritedPipe(t)
	defer r.Close()
	defer w.Close()
	flags := pipeFlags(t, r)
	if flags&unix.O_NONBLOCK != 0 {
		t.Fatal("not inherited blocking shape")
	}
	owned, e := ownApplicationPipe(r, unix.O_RDONLY)
	if e != nil {
		t.Fatal(e)
	}
	if owned.file.SetReadDeadline(time.Now().Add(time.Second)) != nil {
		t.Fatal("owned read not pollable")
	}
	done := make(chan error, 1)
	go func() { var one [1]byte; _, e := owned.Read(one[:]); done <- e }()
	if owned.Close() != nil {
		t.Fatal("lease close")
	}
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrClosed) {
			t.Fatal("closed read outcome")
		}
	case <-time.After(time.Second):
		w.Close()
		<-done
		t.Fatal("owned native read not joined")
	}
	if pipeFlags(t, r) != flags {
		t.Fatal("original flags changed")
	}
	if _, e = w.Write([]byte{'x'}); e != nil {
		t.Fatal("original writer lost")
	}
	var one [1]byte
	if n, e := r.Read(one[:]); n != 1 || e != nil || one[0] != 'x' {
		t.Fatal("original pipe lost")
	}
}
func TestApplicationInheritedPipeWriteCancellation(t *testing.T) {
	r, w := inheritedPipe(t)
	defer r.Close()
	defer w.Close()
	flags := pipeFlags(t, w)
	owned, e := ownApplicationPipe(w, unix.O_WRONLY)
	if e != nil {
		t.Fatal(e)
	}
	// Fill this owned independent NONBLOCK OFD without touching the original's
	// flags. The subsequent File.Write has real backpressure; a complete page
	// remains available for the original-reader retention control after close.
	raw, re := owned.file.SyscallConn()
	if re != nil {
		t.Fatal(re)
	}
	filled := 0
	var fillErr error
	if raw.Control(func(fd uintptr) {
		for filled < 1<<20 {
			n, e := unix.Write(int(fd), make([]byte, 4096))
			if e == unix.EAGAIN {
				return
			}
			if e != nil || n <= 0 {
				fillErr = Err
				return
			}
			filled += n
		}
		fillErr = Err
	}) != nil || fillErr != nil || filled < 4096 {
		t.Fatal("owned pipe fill")
	}
	if owned.file.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
		t.Fatal("owned write not pollable")
	}
	done := make(chan error, 1)
	go func() { _, e := owned.Write(make([]byte, 1<<20)); done <- e }()
	if owned.Close() != nil {
		t.Fatal("lease close")
	}
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrClosed) {
			t.Fatal("closed write outcome")
		}
	case <-time.After(time.Second):
		r.Close()
		<-done
		t.Fatal("owned native write not joined")
	}
	if pipeFlags(t, w) != flags {
		t.Fatal("original writer flags changed")
	}
	var page [4096]byte
	if n, e := r.Read(page[:]); e != nil || n != len(page) {
		t.Fatal("original retained reader")
	}
	if _, e := w.Write([]byte{'y'}); e != nil {
		t.Fatal("original writer closed")
	}
}
func TestApplicationPipeLeaseRefusesOtherObjects(t *testing.T) {
	r, w := inheritedPipe(t)
	defer r.Close()
	defer w.Close()
	if _, e := ownApplicationPipe(r, unix.O_WRONLY); e == nil {
		t.Fatal("wrong pipe role")
	}
	f, e := os.CreateTemp(t.TempDir(), "regular")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e := ownApplicationPipe(f, unix.O_RDWR); e == nil {
		t.Fatal("regular file lease")
	}
}
