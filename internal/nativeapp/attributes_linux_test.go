//go:build linux

package nativeapp

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestNativeApplicationAttributeRefusalRetainsSource(t *testing.T) {
	value := []byte("synthetic unreviewed attribute")
	checkApplicationAttributeRefusal(t, func(path string) error { return unix.Setxattr(path, "user.anv-fixture", value, 0) }, func(path string) bool {
		var result [128]byte
		n, e := unix.Getxattr(path, "user.anv-fixture", result[:])
		return e == nil && string(result[:n]) == string(value)
	})
}
