//go:build darwin

package nativeapp

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestNativeApplicationAttributeRefusalRetainsSource(t *testing.T) {
	value := []byte("0081;00000000;ANV synthetic fixture;")
	checkApplicationAttributeRefusal(t, func(path string) error { return unix.Setxattr(path, "com.apple.quarantine", value, 0) }, func(path string) bool {
		var result [128]byte
		n, e := unix.Getxattr(path, "com.apple.quarantine", result[:])
		return e == nil && string(result[:n]) == string(value)
	})
}
