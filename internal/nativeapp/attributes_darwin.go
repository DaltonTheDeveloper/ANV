//go:build darwin

package nativeapp

import (
	"golang.org/x/sys/unix"
	"os"
)

// In particular, never erase quarantine/provenance by copying its bytes into a
// fresh executable. Review and OS policy must resolve it outside this command.
func applicationAttributes(f *os.File) error {
	n, e := unix.Flistxattr(int(f.Fd()), nil)
	if e != nil || n != 0 {
		return Err
	}
	return nil
}
