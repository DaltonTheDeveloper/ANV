package main

import (
	"strconv"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"golang.org/x/sys/unix"
)

func duplicateAgentAuthPipe(fd, flags int, original *unix.Stat_t) (int, bool, error) {
	// This deliberate proc reopen creates an independent open-file description:
	// O_NONBLOCK never changes the borrowed pipe or another holder's flags.
	owned, e := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if e != nil {
		return -1, false, stage.Err
	}
	var st unix.Stat_t
	if unix.Fstat(owned, &st) != nil || st.Dev != original.Dev || st.Ino != original.Ino || st.Mode != original.Mode {
		_ = unix.Close(owned)
		return -1, false, stage.Err
	}
	return owned, false, nil
}
