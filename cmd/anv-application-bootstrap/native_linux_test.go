//go:build linux

package main

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBootstrapHostRoleRefusesBeforeApplication(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("not an ordinary host process")
	}
	if state, err := newNativeState(); err == nil || state != nil {
		t.Fatal("image-only bootstrap admitted host process")
	}
	for _, test := range []struct {
		stack   uint64
		page    int
		allowed bool
	}{{8 << 20, 4096, true}, {^uint64(0), 65536, true}, {(8 << 20) - 1, 4096, false}, {8 << 20, 2048, false}} {
		if argumentCapacity(test.stack, test.page) != test.allowed {
			t.Fatal("ARG_MAX pre-Ready envelope")
		}
	}
}

func TestBootstrapCLOEXECMarksOnlyExecInheritanceNotRuntimeClosure(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "owned-public-fd-")
	if err != nil {
		t.Fatal("owned file")
	}
	defer file.Close()
	fd := file.Fd()
	flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
	if err != nil {
		t.Fatal("owned FD flags")
	}
	if _, err = unix.FcntlInt(fd, unix.F_SETFD, flags&^unix.FD_CLOEXEC); err != nil {
		t.Fatal("positive inherited FD")
	}
	if cloexecUnrelated() != nil {
		t.Fatal("required Linux close_range CLOEXEC unavailable")
	}
	after, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
	if err != nil || after&unix.FD_CLOEXEC == 0 {
		t.Fatal("unrelated inherited FD not marked")
	}
	if _, err = file.Write([]byte("public sentinel")); err != nil {
		t.Fatal("parent runtime/owned FD was closed")
	}
}
