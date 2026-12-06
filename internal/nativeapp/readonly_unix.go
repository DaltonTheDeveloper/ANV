//go:build !windows

package nativeapp

import "os"

func applicationReadOnly(f *os.File, executable bool) bool {
	fi, e := f.Stat()
	mode := os.FileMode(0400)
	if executable {
		mode = 0500
	}
	return e == nil && fi.Mode().Perm() == mode
}
