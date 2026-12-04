//go:build !windows && !darwin

package securefs

import "os"

// Linux POSIX access ACLs are constrained by the group mask represented in the
// mode bits checked by Private. Native acceptance still tests effective access.
func privateACL(f *os.File) bool         { return true }
func preparePrivateACL(name string) bool { return true }
