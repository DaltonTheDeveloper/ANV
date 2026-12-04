//go:build linux

package guard

// Private interactive integration in progress. These owned terminal primitives
// confer no provider, source, cleanup or public Work authority.
import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

var podmanTerminalOwner sync.Mutex

type podmanTerminal struct {
	original      *workTerminal
	input         int
	output        int
	closed        bool
	closeErr      error
	restoreNeeded bool
}

func podmanTerminalForeground(fd int) error {
	sid, e := unix.Getsid(0)
	group, ge := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	terminalSID, se := unix.IoctlGetInt(fd, unix.TIOCGSID)
	if e != nil || ge != nil || se != nil || group != unix.Getpgrp() || terminalSID != sid {
		return Err
	}
	return nil
}

// Open a separate OFD while RawConn.Control pins the original descriptor number.
// Duplicating alone would share flags with the owner's borrowed terminal. Never
// wrap the new descriptor in File.Fd(), which can clear its nonblocking flag.
func reopenPodmanTerminal(original *os.File, access int) (int, error) {
	if access != unix.O_RDONLY && access != unix.O_WRONLY {
		return -1, Err
	}
	owned := -1
	e := terminalControl(original, func(fd int) error {
		var before, after, actual unix.Stat_t
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		mode := flags & unix.O_ACCMODE
		if e != nil || flags&(unix.O_NONBLOCK|unix.O_ASYNC) != 0 || access == unix.O_RDONLY && mode != unix.O_RDONLY && mode != unix.O_RDWR || access == unix.O_WRONLY && mode != unix.O_WRONLY && mode != unix.O_RDWR || unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFCHR {
			return Err
		}
		if podmanTerminalForeground(fd) != nil {
			return Err
		}
		owned, e = unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), access|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
		if e != nil || owned < 3 {
			return Err
		}
		newFlags, fe := unix.FcntlInt(uintptr(owned), unix.F_GETFL, 0)
		descriptorFlags, de := unix.FcntlInt(uintptr(owned), unix.F_GETFD, 0)
		afterFlags, ae := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if fe != nil || de != nil || ae != nil || newFlags&unix.O_NONBLOCK == 0 || newFlags&unix.O_ASYNC != 0 || newFlags&unix.O_ACCMODE != access || descriptorFlags&unix.FD_CLOEXEC == 0 || afterFlags != flags || unix.Fstat(fd, &after) != nil || unix.Fstat(owned, &actual) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Rdev != after.Rdev || before.Mode != after.Mode || before.Dev != actual.Dev || before.Ino != actual.Ino || before.Rdev != actual.Rdev || before.Mode != actual.Mode || podmanTerminalForeground(fd) != nil || podmanTerminalForeground(owned) != nil {
			return Err
		}
		return nil
	})
	if e != nil {
		if owned >= 0 {
			unix.Close(owned)
		}
		return -1, Err
	}
	return owned, nil
}

func preparePodmanTerminal(in io.Reader, out io.Writer) (result *podmanTerminal, err error) {
	for fd := 0; fd < 3; fd++ {
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil {
			return nil, workRefused("Podman terminal requires stable open standard descriptors")
		}
	}
	if !podmanTerminalOwner.TryLock() {
		return nil, workRefused("Podman terminal already owned")
	}
	original, e := prepareWorkTerminal(in, out)
	if e != nil {
		podmanTerminalOwner.Unlock()
		return nil, e
	}
	t := &podmanTerminal{original: original, input: -1, output: -1}
	defer func() {
		if err != nil {
			t.finish()
		}
	}()
	t.input, e = reopenPodmanTerminal(original.input, unix.O_RDONLY)
	if e != nil {
		return nil, workRefused("Podman independent input terminal OFD")
	}
	t.output, e = reopenPodmanTerminal(original.output, unix.O_WRONLY)
	if e != nil {
		return nil, workRefused("Podman independent output terminal OFD")
	}
	return t, nil
}

// Preflight captures custody without changing device state. Raw entry occurs
// only after the actual Tty upgrade, immediately before starting owned IO.
func (t *podmanTerminal) enterRaw() error {
	if t == nil || t.closed || t.restoreNeeded {
		return Err
	}
	state, e := unix.IoctlGetTermios(t.input, unix.TCGETS)
	if e != nil || *state != t.original.state {
		return workRefused("Podman terminal state changed before raw entry")
	}
	raw := t.original.state
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if podmanTerminalForeground(t.input) != nil {
		return workRefused("Podman owner terminal lost foreground before raw entry")
	}
	t.restoreNeeded = true // even an errored TCSETS may have changed device state
	if unix.IoctlSetTermios(t.input, unix.TCSETS, &raw) != nil {
		return workRefused("Podman owner raw terminal")
	}
	return nil
}

// Bounded polls only on independently opened nonblocking OFDs. The caller owns
// cancellation and joins every user before finish; no concurrent raw-FD close
// can cause a later poll/read/write to reach a reused descriptor.
func podmanTerminalReady(ctx context.Context, fd int, event int16) error {
	for ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(fd), Events: event}}
		_, e := unix.Poll(fds, 25)
		if e == unix.EINTR {
			continue
		}
		if e != nil || fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return Err
		}
		if fds[0].Revents&event != 0 || event == unix.POLLIN && fds[0].Revents&unix.POLLHUP != 0 {
			return ctx.Err()
		}
		if fds[0].Revents&unix.POLLHUP != 0 {
			return io.EOF
		}
	}
	return ctx.Err()
}

func (t *podmanTerminal) read(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if t.closed || podmanTerminalForeground(t.input) != nil {
			return 0, Err
		}
		if e := podmanTerminalReady(ctx, t.input, unix.POLLIN); e != nil {
			return 0, e
		}
		n, e := unix.Read(t.input, p)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return 0, e
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

func (t *podmanTerminal) write(ctx context.Context, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		if t.closed || podmanTerminalForeground(t.output) != nil {
			return total, Err
		}
		if e := podmanTerminalReady(ctx, t.output, unix.POLLOUT); e != nil {
			return total, e
		}
		n, e := unix.Write(t.output, p[total:])
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return total, e
		}
		total += n
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

// Only after all IO users are joined. No drain/fsync waits on guest output.
func (t *podmanTerminal) finish() error {
	if t == nil {
		return nil
	}
	if t.closed {
		return t.closeErr
	}
	t.closed = true
	for _, fd := range []int{t.input, t.output} {
		if fd >= 0 {
			t.closeErr = errors.Join(t.closeErr, unix.Close(fd))
		}
	}
	if t.restoreNeeded && terminalControl(t.original.input, podmanTerminalForeground) != nil {
		// Foreground transfer is not supported yet. Avoid a background TCSETS
		// SIGTTOU stop; no restored-state/result claim can follow this refusal.
		t.closeErr = errors.Join(t.closeErr, workRefused("Podman terminal foreground lost before restore"))
		t.restoreNeeded = false
	}
	if t.restoreNeeded {
		t.closeErr = errors.Join(t.closeErr, t.original.finish())
	} else if !t.original.finished {
		// Before any raw attempt, intake errors have no restoration authority.
		// In particular, never overwrite a newer owner state detected at intake.
		t.original.finished = true
		t.original.err = errors.Join(t.original.input.Close(), t.original.output.Close())
		t.closeErr = errors.Join(t.closeErr, t.original.err)
	}
	podmanTerminalOwner.Unlock()
	return t.closeErr
}
