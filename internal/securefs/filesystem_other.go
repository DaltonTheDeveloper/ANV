//go:build !windows && !linux

package securefs

import "os"

func privateFilesystem(f *os.File) bool { return true }
