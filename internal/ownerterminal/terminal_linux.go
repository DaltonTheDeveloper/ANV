//go:build linux

package ownerterminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// linuxTerminal owns a fresh open description of the caller's controlling
// terminal. In particular, it never changes the status flags of standard I/O.
type linuxTerminal struct {
	mu        sync.Mutex
	fd        int
	pid, pgrp int
	sid       int
	stdio     [2]unix.Stat_t
	original  unix.Termios
	raw       bool
	closing   bool
	done      chan struct{}
	finished  chan struct{}
	active    sync.WaitGroup
	finishErr error
}

func linuxSameTTY(a, b unix.Stat_t) bool {
	return a.Mode&unix.S_IFMT == unix.S_IFCHR && b.Mode&unix.S_IFMT == unix.S_IFCHR &&
		a.Dev == b.Dev && a.Ino == b.Ino && a.Rdev == b.Rdev
}

func openNative() (nativeTerminal, error) {
	t := &linuxTerminal{fd: -1, pid: unix.Getpid(), pgrp: unix.Getpgrp(), done: make(chan struct{}), finished: make(chan struct{})}
	var err error
	for fd := 0; fd < 3; fd++ {
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil {
			return nil, Err
		}
	}
	if t.sid, err = unix.Getsid(0); err != nil {
		return nil, fmt.Errorf("owner terminal session: %w", err)
	}
	for fd := range t.stdio {
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		access := flags & unix.O_ACCMODE
		if e != nil || fd == 0 && access != unix.O_RDONLY && access != unix.O_RDWR || fd == 1 && access != unix.O_WRONLY && access != unix.O_RDWR {
			return nil, Err
		}
		if err = unix.Fstat(fd, &t.stdio[fd]); err != nil {
			return nil, fmt.Errorf("owner terminal standard handle: %w", err)
		}
		if _, err = unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
			return nil, fmt.Errorf("owner terminal requires terminal standard input and output: %w", err)
		}
		fg, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if e != nil || fg != t.pgrp {
			return nil, errors.New("owner terminal standard handles must be foreground controlling terminals")
		}
	}
	if !linuxSameTTY(t.stdio[0], t.stdio[1]) {
		return nil, errors.New("owner terminal standard input and output must name the same terminal")
	}
	// /dev/tty resolves the existing controlling terminal; there is no named TTY,
	// redirected-input or new-terminal fallback. This open does not share flags
	// with the inherited descriptors. The /dev/tty alias has its own device inode,
	// so its stat is not confused with the actual slave device's stat.
	t.fd, err = unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("owner controlling terminal: %w", err)
	}
	fail := func(e error) (nativeTerminal, error) {
		return nil, errors.Join(e, unix.Close(t.fd))
	}
	flags, fe := unix.FcntlInt(uintptr(t.fd), unix.F_GETFL, 0)
	fdFlags, de := unix.FcntlInt(uintptr(t.fd), unix.F_GETFD, 0)
	if t.fd < 3 || fe != nil || de != nil || flags&unix.O_NONBLOCK == 0 || flags&unix.O_ASYNC != 0 || fdFlags&unix.FD_CLOEXEC == 0 {
		return fail(Err)
	}
	if err = t.foreground(); err != nil {
		return fail(err)
	}
	attrs, err := unix.IoctlGetTermios(t.fd, unix.TCGETS)
	if err != nil {
		return fail(fmt.Errorf("owner terminal attributes: %w", err))
	}
	for fd := range t.stdio {
		stdioAttrs, e := unix.IoctlGetTermios(fd, unix.TCGETS)
		if e != nil || *stdioAttrs != *attrs {
			return fail(errors.New("owner terminal attributes do not match its standard handles"))
		}
	}
	t.original = *attrs
	if _, _, err = t.size(); err != nil {
		return fail(err)
	}
	return t, nil
}

func (t *linuxTerminal) foreground() error {
	if e := t.ownedForeground(); e != nil {
		return e
	}
	for fd := range t.stdio {
		var s unix.Stat_t
		if err := unix.Fstat(fd, &s); err != nil || !linuxSameTTY(t.stdio[fd], s) {
			return errors.New("owner terminal standard handle changed")
		}
		fg, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		terminalSID, sidErr := unix.IoctlGetInt(fd, unix.TIOCGSID)
		if e != nil || fg != t.pgrp || sidErr != nil || terminalSID != t.sid {
			return Err
		}
	}
	return nil
}

func (t *linuxTerminal) ownedForeground() error {
	sid, err := unix.Getsid(0)
	if err != nil || unix.Getpid() != t.pid || unix.Getpgrp() != t.pgrp || sid != t.sid {
		return errors.New("owner terminal process or session changed")
	}
	fg, err := unix.IoctlGetInt(t.fd, unix.TIOCGPGRP)
	terminalSID, sidErr := unix.IoctlGetInt(t.fd, unix.TIOCGSID)
	if err != nil || fg != t.pgrp || sidErr != nil || terminalSID != t.sid {
		return errors.New("owner controlling terminal is no longer foreground")
	}
	return nil
}

func (t *linuxTerminal) begin() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return -1, io.ErrClosedPipe
	}
	t.active.Add(1)
	return t.fd, nil
}

func (t *linuxTerminal) interrupted(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-t.done:
		return io.ErrClosedPipe
	default:
		return nil
	}
}

func (t *linuxTerminal) ready(ctx context.Context, fd int, event int16) error {
	for {
		if err := t.interrupted(ctx); err != nil {
			return err
		}
		if err := t.foreground(); err != nil {
			return err
		}
		wait := 50
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return context.DeadlineExceeded
			}
			if remaining < 50*time.Millisecond {
				wait = int((remaining + time.Millisecond - 1) / time.Millisecond)
			}
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: event}}
		_, err := unix.Poll(p, wait)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("owner terminal poll: %w", err)
		}
		if err = t.interrupted(ctx); err != nil {
			return err
		}
		if p[0].Revents&unix.POLLNVAL != 0 {
			return io.ErrClosedPipe
		}
		if p[0].Revents&event != 0 {
			return t.foreground()
		}
		if p[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0 {
			return io.EOF
		}
	}
}

func (t *linuxTerminal) read(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, errors.New("owner terminal requires a context")
	}
	fd, err := t.begin()
	if err != nil {
		return 0, err
	}
	defer t.active.Done()
	if len(p) == 0 {
		return 0, t.interrupted(ctx)
	}
	for {
		if err = t.ready(ctx, fd, unix.POLLIN); err != nil {
			return 0, err
		}
		n, e := unix.Read(fd, p)
		if n > 0 {
			return n, e
		}
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if n == 0 && e == nil {
			e = io.EOF
		}
		if n < 0 {
			n = 0
		}
		return n, e
	}
}

func (t *linuxTerminal) write(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, errors.New("owner terminal requires a context")
	}
	fd, err := t.begin()
	if err != nil {
		return 0, err
	}
	defer t.active.Done()
	written := 0
	for written < len(p) {
		if err = t.ready(ctx, fd, unix.POLLOUT); err != nil {
			return written, err
		}
		end := written + 16384
		if end > len(p) {
			end = len(p)
		}
		n, e := unix.Write(fd, p[written:end])
		if n > 0 {
			written += n
		}
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return written, e
		}
		if n == 0 {
			return written, io.ErrNoProgress
		}
	}
	return written, t.interrupted(ctx)
}

func (t *linuxTerminal) size() (uint16, uint16, error) {
	fd, err := t.begin()
	if err != nil {
		return 0, 0, err
	}
	defer t.active.Done()
	if err = t.foreground(); err != nil {
		return 0, 0, err
	}
	w, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, fmt.Errorf("owner terminal size: %w", err)
	}
	if w.Row == 0 || w.Row > 4096 || w.Col == 0 || w.Col > 4096 {
		return 0, 0, errors.New("owner terminal geometry must be within 1..4096 rows and columns")
	}
	return w.Row, w.Col, nil
}

func (t *linuxTerminal) restore() error {
	fence := t.foreground()
	if err := t.ownedForeground(); err != nil {
		return fmt.Errorf("owner terminal restoration requires foreground ownership: %w", err)
	}
	if err := unix.IoctlSetTermios(t.fd, unix.TCSETS, &t.original); err != nil {
		return fmt.Errorf("restore owner terminal mode: %w", err)
	}
	got, err := unix.IoctlGetTermios(t.fd, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("verify restored owner terminal mode: %w", err)
	}
	if *got != t.original {
		return errors.New("owner terminal mode restoration did not match")
	}
	t.raw = false
	return fence
}

func (t *linuxTerminal) enterRaw() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return io.ErrClosedPipe
	}
	if t.raw {
		return errors.New("owner terminal raw mode already entered")
	}
	if err := t.foreground(); err != nil {
		return err
	}
	current, err := unix.IoctlGetTermios(t.fd, unix.TCGETS)
	if err != nil || *current != t.original {
		return errors.New("owner terminal attributes changed before raw mode")
	}
	raw := t.original
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	t.raw = true // A failed TCSETS may still have changed the underlying terminal.
	if err = unix.IoctlSetTermios(t.fd, unix.TCSETS, &raw); err != nil {
		return fmt.Errorf("enter owner terminal raw mode: %w", err)
	}
	got, err := unix.IoctlGetTermios(t.fd, unix.TCGETS)
	if err != nil || *got != raw {
		return errors.Join(errors.New("owner terminal raw mode did not match"), t.restore())
	}
	return nil
}

func (t *linuxTerminal) finish() error {
	t.mu.Lock()
	if t.closing {
		t.mu.Unlock()
		<-t.finished
		return t.finishErr
	}
	t.closing = true
	close(t.done)
	t.mu.Unlock()
	// All reads/writes use nonblocking I/O and finite polls. Do not close an FD
	// still used by an operation, since its number could otherwise be reused.
	t.active.Wait()
	err := t.foreground()
	if t.raw {
		err = errors.Join(err, t.restore())
	}
	err = errors.Join(err, unix.Close(t.fd))
	t.mu.Lock()
	t.finishErr = err
	close(t.finished)
	t.mu.Unlock()
	return err
}
