package main

import (
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"golang.org/x/sys/unix"
)

func duplicateAgentAuthPipe(fd, flags int, original *unix.Stat_t) (int, bool, error) {
	owned, e := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if e != nil {
		return -1, false, stage.Err
	}
	// macOS has no independent Linux-style proc reopen. This explicit command
	// requires an exclusively owned, dedicated stdin pipe. Restore through this
	// owned duplicate before publication on success, refusal and cancellation.
	// SIGKILL/host failure cannot promise restoration of shared OFD flags.
	restore := flags&unix.O_NONBLOCK == 0
	if restore {
		if _, e = unix.FcntlInt(uintptr(owned), unix.F_SETFL, flags|unix.O_NONBLOCK); e != nil {
			_ = unix.Close(owned)
			return -1, false, stage.Err
		}
	}
	return owned, restore, nil
}
