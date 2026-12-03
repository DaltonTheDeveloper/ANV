//go:build !windows

package nativeapp

import "os"

func publicApplicationFixture(path string) error {
	fi, e := os.Stat(path)
	if e != nil {
		return e
	}
	mode := os.FileMode(0644)
	if fi.IsDir() {
		mode = 0755
	}
	return os.Chmod(path, mode)
}
