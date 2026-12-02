//go:build linux

package guard

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestKernelNativeOwnProcessAndFilesystemControls(t *testing.T) {
	r, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		t.Fatal("native own proc root")
	}
	defer r.Close()
	birth, e := kernelBirth(r, os.Getpid())
	if e != nil || birth == "" {
		t.Fatal("native own process birth")
	}
	if _, e := kernelBirth(r, os.Getpid()+1); e == nil {
		t.Fatal("changed PID accepted")
	}
	if _, e := kernelRoot(t.TempDir(), unix.PROC_SUPER_MAGIC); e == nil {
		t.Fatal("ordinary files passed as kernel proc")
	}
	fd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		t.Fatal("native pidfd unavailable")
	}
	defer unix.Close(fd)
	if !pidfdLive(fd) {
		t.Fatal("live own process refused")
	}
	if kernelNamespaceMapping(os.Getpid()) != nil {
		t.Fatal("own namespace/root mapping refused")
	}
	if kernelNamespaceMapping(0) == nil {
		t.Fatal("invalid peer PID accepted")
	}
	if _, _, e := measureKernel(os.Getpid(), "invalid", nil, nil, false); e == nil {
		t.Fatal("arbitrary process probe accepted")
	}
}
