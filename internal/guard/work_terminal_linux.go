//go:build linux

package guard

import (
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Own both exact terminal references. A caller closing/reusing its borrowed
// stdin/stdout cannot redirect restoration or the Docker child's terminal.
type workTerminal struct {
	input, output *os.File
	state         unix.Termios
	finished      bool
	err           error
}

// Streaming may start before the CLI's resize listener is installed. Refresh
// only the exact owned child; never read input or signal a guest/caller PID.
func (t *workTerminal) refreshResize(client *os.Process) func() {
	stop, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				// The ordinary CLI monitor reads its current stdout geometry.
				// Its single-slot channel coalesces these bounded refreshes.
				_ = client.Signal(syscall.SIGWINCH)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop) }); <-joined }
}

func duplicateWorkTerminal(value any) (*os.File, error) {
	f, ok := value.(*os.File)
	if !ok || f == nil {
		return nil, Err
	}
	raw, e := f.SyscallConn()
	if e != nil {
		return nil, Err
	}
	duplicate := -1
	var operation error
	if raw.Control(func(fd uintptr) {
		duplicate, operation = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 3)
	}) != nil || operation != nil {
		if duplicate >= 0 {
			unix.Close(duplicate)
		}
		return nil, Err
	}
	owned := os.NewFile(uintptr(duplicate), "anv-owner-terminal")
	if owned == nil {
		unix.Close(duplicate)
		return nil, Err
	}
	return owned, nil
}

func terminalControl(f *os.File, operation func(int) error) error {
	raw, e := f.SyscallConn()
	if e != nil {
		return Err
	}
	var result error
	if raw.Control(func(fd uintptr) { result = operation(int(fd)) }) != nil || result != nil {
		return Err
	}
	return nil
}

func workPTYKernelSupported(release string) bool {
	r := strings.ToLower(release)
	return len(r) > 0 && len(r) < 256 && !strings.Contains(r, "microsoft") && !strings.Contains(r, "wsl")
}

func prepareWorkTerminal(in io.Reader, out io.Writer) (*workTerminal, error) {
	var host unix.Utsname
	if unix.Uname(&host) != nil || !workPTYKernelSupported(unix.ByteSliceToString(host.Release[:])) {
		return nil, Err
	}
	input, e := duplicateWorkTerminal(in)
	if e != nil {
		return nil, Err
	}
	output, e := duplicateWorkTerminal(out)
	if e != nil {
		input.Close()
		return nil, Err
	}
	accepted := false
	defer func() {
		if !accepted {
			input.Close()
			output.Close()
		}
	}()
	var inputStat, outputStat unix.Stat_t
	var state *unix.Termios
	sid, e := unix.Getsid(0)
	if e != nil {
		return nil, Err
	}
	check := func(fd int, stat *unix.Stat_t) error {
		if unix.Fstat(fd, stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFCHR {
			return Err
		}
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		// The Docker CLI may use File.Fd on its inherited terminal. Refuse
		// nonblocking/asynchronous OFDs rather than let it change owner flags.
		if e != nil || flags&(unix.O_NONBLOCK|unix.O_ASYNC) != 0 {
			return Err
		}
		group, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if e != nil || group != unix.Getpgrp() {
			return Err
		}
		terminalSID, e := unix.IoctlGetInt(fd, unix.TIOCGSID)
		if e != nil || terminalSID != sid {
			return Err
		}
		if _, e := unix.IoctlGetTermios(fd, unix.TCGETS); e != nil {
			return Err
		}
		return nil
	}
	if terminalControl(input, func(fd int) error {
		if check(fd, &inputStat) != nil {
			return Err
		}
		var e error
		state, e = unix.IoctlGetTermios(fd, unix.TCGETS)
		return e
	}) != nil || terminalControl(output, func(fd int) error { return check(fd, &outputStat) }) != nil {
		return nil, Err
	}
	if inputStat.Dev != outputStat.Dev || inputStat.Ino != outputStat.Ino || inputStat.Rdev != outputStat.Rdev {
		return nil, Err
	}
	accepted = true
	return &workTerminal{input: input, output: output, state: *state}, nil
}

// Called only after the Docker CLI has been fully reaped. TCSETS deliberately
// does not drain guest-controlled output. First failure remains sticky.
func (t *workTerminal) finish() error {
	if t.finished {
		return t.err
	}
	t.finished = true
	if terminalControl(t.input, func(fd int) error { return unix.IoctlSetTermios(fd, unix.TCSETS, &t.state) }) != nil {
		t.err = Err
	}
	if t.input.Close() != nil {
		t.err = Err
	}
	if t.output.Close() != nil {
		t.err = Err
	}
	return t.err
}
