package main

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestAgentAuthImportRefusesWindowsMessagePipe(t *testing.T) {
	name, e := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\anv-synthetic-auth-import-%d-%d`, os.Getpid(), time.Now().UnixNano()))
	if e != nil {
		t.Fatal(e)
	}
	handle, e := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_INBOUND|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_NOWAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nil)
	if e != nil {
		t.Fatal("native synthetic message pipe", e)
	}
	defer windows.CloseHandle(handle)
	if validateAgentAuthPipeHandle(handle) == nil {
		t.Fatal("message pipe was admitted to byte-stream credential input")
	}
}

func TestAgentAuthImportWindowsOwnedCloseFailureIsSticky(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	p, e := openAgentAuthPipe(r)
	if e != nil {
		_ = r.Close()
		t.Fatal("native anonymous local byte pipe", e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	// Close the owned reference with no later handle allocation before cleanup;
	// a repeated Close must retain failure and never target a reused handle.
	if windows.CloseHandle(p.(*nativeAgentAuthPipe).handle) != nil || p.Close() == nil || p.Close() == nil {
		t.Fatal("native owned cleanup failure not sticky")
	}
}
