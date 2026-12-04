//go:build linux

package guard

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnlineToolTrustUsesNativeMetadata(t *testing.T) {
	tool, e := openOnlineTool("/usr/bin/true", "/bin/true")
	if e != nil || tool == nil || !tool.current() {
		t.Fatal("root-owned native metadata positive", e)
	}
	if tool.file.Close() != nil || tool.current() {
		t.Fatal("closed executable custody accepted")
	}
}

func TestOnlineUnknownAllocationClosesOnlyOwnedHandles(t *testing.T) {
	for _, mode := range []string{"network", "volume", "container"} {
		t.Run(mode, func(t *testing.T) {
			file, e := os.CreateTemp(t.TempDir(), "owned-proof-")
			if e != nil {
				t.Fatal(e)
			}
			fd := int(file.Fd())
			s := &onlineSession{netns: file}
			switch mode {
			case "network":
				s.networkAttempted = true
			case "volume":
				s.networkAcknowledged = true
				s.volumeAttempted = true
			case "container":
				s.networkAcknowledged = true
				s.volumeAcknowledged = true
				s.containerAttempted = true
			}
			if !s.unresolvedAllocation() || s.finish() == nil {
				t.Fatal("unknown allocation granted cleanup")
			}
			if _, e = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(e, unix.EBADF) {
				t.Fatal("owned proof handle not closed")
			}
			// Require an observed replacement of the released exact slot; never
			// overwrite a potentially unrelated live FD to manufacture reuse.
			other, e := os.CreateTemp(t.TempDir(), "replacement-")
			if e != nil {
				t.Fatal(e)
			}
			defer other.Close()
			if int(other.Fd()) != fd {
				t.Fatal("fixture did not observe exact released-slot reuse")
			}
			if s.finish() == nil {
				t.Fatal("sticky unknown refusal lost")
			}
			if _, e = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil {
				t.Fatal("repeat finish closed a foreign replacement")
			}
		})
	}
}
