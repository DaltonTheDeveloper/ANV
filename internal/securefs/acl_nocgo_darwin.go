//go:build darwin && !cgo

package securefs

import "os"

// Build native macOS candidates with the system SDK and cgo. A cross-build
// without the native ACL API must refuse private storage, never use mode alone.
func privateACL(f *os.File) bool         { return false }
func preparePrivateACL(name string) bool { return false }
