//go:build !windows

package guard

import (
	"os"

	"golang.org/x/sys/unix"
)

func journalLock(f *os.File) error {
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return Err
	}
	return nil
}
