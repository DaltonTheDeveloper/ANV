//go:build linux

package nativeapp

import (
	"golang.org/x/sys/unix"
	"os"
)

// Capabilities and unknown extended attributes are not silently stripped into
// an executable bundle. The initial profile requires an unadorned owner build.
func applicationAttributes(f *os.File) error {
	n, e := unix.Flistxattr(int(f.Fd()), nil)
	if e != nil || n != 0 {
		return Err
	}
	return nil
}
