//go:build !windows

package securefs

import (
	"fmt"
	"os"
	"syscall"
)

// Identity is private migration metadata, never a public reference or digest.
func Identity(f *os.File) (string, error) {
	fi, e := f.Stat()
	if e != nil {
		return "", Err
	}
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", Err
	}
	return fmt.Sprintf("unix:%d:%d", s.Dev, s.Ino), nil
}
