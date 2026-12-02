//go:build linux

package guard

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

func serviceTrustedParents(name string) bool {
	for p := filepath.Dir(name); ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
func serviceProfileNamespace(name string) bool {
	// Private parent and trusted ancestors prevent a less privileged owner from
	// rebinding a path consumed later by a rootful service.
	parent := filepath.Dir(name)
	for p := parent; ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if unix.Lstat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
			return false
		}
		if p == parent && (st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0) {
			return false
		}
		if st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
func serviceNativeArchitecture() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	b := []byte{}
	for _, c := range u.Machine {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return runtime.GOARCH == "amd64" && string(b) == "x86_64" || runtime.GOARCH == "arm64" && string(b) == "aarch64"
}
func serviceSocketOwned(path string) bool {
	var st unix.Stat_t
	// The enclosing provision is already owner-private. Only an owned socket
	// may be hardened; Serve verifies0600 before declaring readiness.
	return unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK && st.Uid == uint32(os.Geteuid())
}
func startControlledService(c *exec.Cmd) (func(), error) {
	runtime.LockOSThread()
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	if e := c.Start(); e != nil {
		runtime.UnlockOSThread()
		return nil, Err
	}
	return runtime.UnlockOSThread, nil
}
