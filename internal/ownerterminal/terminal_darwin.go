//go:build darwin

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

// darwinTerminal owns a fresh open description of the caller's controlling
// terminal. In particular, it never changes the status flags of standard I/O.
type darwinTerminal struct {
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

func darwinSameTTY(a, b unix.Stat_t) bool {
	return a.Mode&unix.S_IFMT == unix.S_IFCHR && b.Mode&unix.S_IFMT == unix.S_IFCHR &&
		a.Dev == b.Dev && a.Ino == b.Ino && a.Rdev == b.Rdev
}

func openNative() (nativeTerminal, error) {
	t := &darwinTerminal{fd: -1, pid: unix.Getpid(), pgrp: unix.Getpgrp(), done: make(chan struct{}), finished: make(chan struct{})}
	var err error
	if t.sid, err = unix.Getsid(0); err != nil {
		return nil, fmt.Errorf("owner terminal session: %w", err)
	}
	// Refuse closed standard slots before opening anything: otherwise open could
	// allocate one of those slots and silently replace process-global standard I/O.
	for fd := 0; fd < 3; fd++ {
		if _, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			return nil, errors.New("owner terminal requires all standard handles to remain open")
		}
	}
	for fd := range t.stdio {
		if err = unix.Fstat(fd, &t.stdio[fd]); err != nil {
			return nil, fmt.Errorf("owner terminal standard handle: %w", err)
		}
		if _, err = unix.IoctlGetTermios(fd, unix.TIOCGETA); err != nil {
			return nil, fmt.Errorf("owner terminal requires terminal standard input and output: %w", err)
		}
		fg, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if e != nil || fg != t.pgrp {
			return nil, errors.New("owner terminal standard handles must be foreground controlling terminals")
		}
	}
	if !darwinSameTTY(t.stdio[0], t.stdio[1]) {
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
	if t.fd < 3 {
		return fail(errors.New("owner terminal refused a standard descriptor slot"))
	}
	fdFlags, flagErr := unix.FcntlInt(uintptr(t.fd), unix.F_GETFD, 0)
	statusFlags, statusErr := unix.FcntlInt(uintptr(t.fd), unix.F_GETFL, 0)
	if flagErr != nil || statusErr != nil || fdFlags&unix.FD_CLOEXEC == 0 ||
		statusFlags&unix.O_NONBLOCK == 0 || statusFlags&unix.O_ACCMODE != unix.O_RDWR {
		return fail(errors.New("owner terminal descriptor flags did not match"))
	}
	if err = t.foreground(); err != nil {
		return fail(err)
	}
	attrs, err := unix.IoctlGetTermios(t.fd, unix.TIOCGETA)
	if err != nil {
		return fail(fmt.Errorf("owner terminal attributes: %w", err))
	}
	for fd := range t.stdio {
		stdioAttrs, e := unix.IoctlGetTermios(fd, unix.TIOCGETA)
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

func (t *darwinTerminal) ownedForeground() error {
	sid, err := unix.Getsid(0)
	if err != nil || unix.Getpid() != t.pid || unix.Getpgrp() != t.pgrp || sid != t.sid {
		return errors.New("owner terminal process or session changed")
	}
	fg, err := unix.IoctlGetInt(t.fd, unix.TIOCGPGRP)
	if err != nil || fg != t.pgrp {
		return errors.New("owner controlling terminal is no longer foreground")
	}
	return nil
}

func (t *darwinTerminal) foreground() error {
	if err := t.ownedForeground(); err != nil {
		return err
	}
	for fd := range t.stdio {
		var s unix.Stat_t
		if err := unix.Fstat(fd, &s); err != nil || !darwinSameTTY(t.stdio[fd], s) {
			return errors.New("owner terminal standard handle changed")
		}
		fg, e := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if e != nil || fg != t.pgrp {
			return errors.New("owner terminal is no longer foreground")
		}
	}
	return nil
}

func (t *darwinTerminal) begin() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return -1, io.ErrClosedPipe
	}
	t.active.Add(1)
	return t.fd, nil
}

func (t *darwinTerminal) interrupted(ctx context.Context) error {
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

// darwinSelectReady waits only on the original owned nonblocking terminal.
// Darwin's /dev/tty alias can report POLLNVAL through poll even while its
// checked foreground/termios operations succeed. select is the primary native
// readiness API here; there is no descriptor reopen or secondary fallback.
func darwinSelectReady(fd int, event int16, wait time.Duration, call func(int, *unix.FdSet, *unix.FdSet, *unix.FdSet, *unix.Timeval) (int, error)) (bool, error) {
	var selected unix.FdSet
	if fd < 3 || fd >= unix.FD_SETSIZE || fd >= len(selected.Bits)*unix.NFDBITS ||
		(event != unix.POLLIN && event != unix.POLLOUT) || wait <= 0 || wait > 50*time.Millisecond || call == nil {
		return false, errors.New("owner terminal select request refused")
	}
	selected.Set(fd) // Bounds are checked before any native FD_SET operation.
	expected := selected
	var read, write *unix.FdSet
	if event == unix.POLLIN {
		read = &selected
	} else {
		write = &selected
	}
	// Round down to the native microsecond resolution. This never extends an
	// earlier caller deadline; a sub-microsecond remainder uses a zero wait.
	timeout := unix.NsecToTimeval(int64(wait/time.Microsecond) * int64(time.Microsecond))
	n, e := call(fd+1, read, write, nil, &timeout)
	if e != nil {
		return false, e
	}
	if n == 0 && selected == (unix.FdSet{}) {
		return false, nil
	}
	if n == 1 && selected == expected {
		return true, nil
	}
	return false, errors.New("owner terminal select result refused")
}

func (t *darwinTerminal) ready(ctx context.Context, fd int, event int16) error {
	for {
		if err := t.interrupted(ctx); err != nil {
			return err
		}
		if err := t.foreground(); err != nil {
			return err
		}
		wait := 50 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return context.DeadlineExceeded
			}
			if remaining < wait {
				wait = remaining
			}
		}
		ready, err := darwinSelectReady(fd, event, wait, unix.Select)
		if err == unix.EINTR {
			continue // Re-enter both cancellation and foreground custody fences.
		}
		if err != nil {
			return fmt.Errorf("owner terminal select: %w", err)
		}
		if err = t.interrupted(ctx); err != nil {
			return err
		}
		if ready {
			return t.foreground()
		}
	}
}

func (t *darwinTerminal) read(ctx context.Context, p []byte) (int, error) {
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

func (t *darwinTerminal) write(ctx context.Context, p []byte) (int, error) {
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

func (t *darwinTerminal) size() (uint16, uint16, error) {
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

// darwinRestoreDifference describes only fixed classes of already-read state.
// It never renders control characters, flags, speeds or other owner data.
func darwinRestoreDifference(original, got unix.Termios) string {
	if got == original {
		return "equal"
	}
	pendinOnly := got.Lflag^original.Lflag == unix.PENDIN
	controlsChanged := got.Cc[unix.VMIN] != original.Cc[unix.VMIN] || got.Cc[unix.VTIME] != original.Cc[unix.VTIME]
	other := got
	other.Lflag = original.Lflag
	other.Cc[unix.VMIN], other.Cc[unix.VTIME] = original.Cc[unix.VMIN], original.Cc[unix.VTIME]
	if other != original {
		return "other-fields"
	}
	if pendinOnly && controlsChanged {
		return "pendin-vmin-vtime-only"
	}
	if pendinOnly {
		return "pendin-only"
	}
	if got.Lflag == original.Lflag && controlsChanged {
		return "vmin-vtime-only"
	}
	return "other-fields"
}

func darwinCanonicalRestorePending(original, got unix.Termios) bool {
	if original.Lflag&unix.ICANON == 0 || original.Lflag&unix.PENDIN != 0 {
		return false
	}
	expected := original
	expected.Lflag |= unix.PENDIN
	return got == expected
}

func (t *darwinTerminal) restore() error {
	// Borrowed-handle drift must refuse final authority, but it must not prevent
	// restoring the original mode through a still-owned foreground descriptor.
	fenceErr := t.foreground()
	if err := t.ownedForeground(); err != nil {
		return errors.Join(fenceErr, fmt.Errorf("owner terminal restoration requires foreground ownership: %w", err))
	}
	if err := unix.IoctlSetTermios(t.fd, unix.TIOCSETA, &t.original); err != nil {
		return errors.Join(fenceErr, fmt.Errorf("restore owner terminal mode: %w", err))
	}
	got, err := unix.IoctlGetTermios(t.fd, unix.TIOCGETA)
	if err != nil {
		return errors.Join(fenceErr, fmt.Errorf("verify restored owner terminal mode: %w", err))
	}
	if darwinCanonicalRestorePending(t.original, *got) {
		// XNU's noncanonical→canonical TIOCSETA adds PENDIN even with no
		// input queued, and another setter preserves it. A read-readiness
		// query runs ttypend through native read-readiness/ttnread. This performs normal
		// canonical processing of queued input (including normal control-
		// character effects); it is not a user-space read, flush or promise
		// to preserve/discard input. Every other field must already match.
		if err := t.ownedForeground(); err != nil {
			return errors.Join(fenceErr, fmt.Errorf("owner terminal canonical settlement requires foreground ownership: %w", err))
		}
		// The helper floors one nanosecond to a fresh zero-microsecond
		// native timeout. Call it once directly, never the retrying loop.
		if _, err := darwinSelectReady(t.fd, unix.POLLIN, time.Nanosecond, unix.Select); err != nil {
			return errors.Join(fenceErr, fmt.Errorf("settle owner terminal canonical mode: %w", err))
		}
		got, err = unix.IoctlGetTermios(t.fd, unix.TIOCGETA)
		if err != nil {
			return errors.Join(fenceErr, fmt.Errorf("verify settled owner terminal mode: %w", err))
		}
		fenceErr = errors.Join(fenceErr, t.foreground())
	}
	if *got != t.original {
		return errors.Join(fenceErr, errors.New("owner terminal mode restoration did not match: "+darwinRestoreDifference(t.original, *got)))
	}
	t.raw = false
	return fenceErr
}

func (t *darwinTerminal) enterRaw() error {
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
	current, err := unix.IoctlGetTermios(t.fd, unix.TIOCGETA)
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
	// Even a failed ioctl may have partly changed terminal state. Finish owns the
	// checked restoration after any attempted raw-mode mutation.
	t.raw = true
	if err = unix.IoctlSetTermios(t.fd, unix.TIOCSETA, &raw); err != nil {
		return fmt.Errorf("enter owner terminal raw mode: %w", err)
	}
	got, err := unix.IoctlGetTermios(t.fd, unix.TIOCGETA)
	if err != nil || *got != raw {
		return errors.New("owner terminal raw mode did not match")
	}
	return nil
}

func (t *darwinTerminal) finish() error {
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
