//go:build linux || darwin

package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"golang.org/x/sys/unix"
)

type nativeAgentAuthPipe struct {
	fd       int
	flags    int
	restore  bool
	closed   bool
	closeErr error
}

func openAgentAuthPipe(input io.Reader) (agentAuthPipe, error) {
	f, ok := input.(*os.File)
	if !ok || f == nil {
		return nil, stage.Err
	}
	raw, e := f.SyscallConn()
	if e != nil {
		return nil, stage.Err
	}
	p := &nativeAgentAuthPipe{fd: -1}
	var inner error
	e = raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		flags, fe := unix.FcntlInt(fd, unix.F_GETFL, 0)
		if unix.Fstat(int(fd), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO || fe != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_ASYNC != 0 {
			inner = stage.Err
			return
		}
		p.fd, p.restore, inner = duplicateAgentAuthPipe(int(fd), flags, &st)
		p.flags = flags
	})
	if e != nil || inner != nil || p.fd < 0 {
		_ = p.Close()
		return nil, stage.Err
	}
	return p, nil
}

func (p *nativeAgentAuthPipe) Read(ctx context.Context, dst []byte) (int, error) {
	for {
		if ctx.Err() != nil || p.closed || len(dst) == 0 {
			return 0, stage.Err
		}
		n, e := unix.Read(p.fd, dst)
		if e == nil {
			if n == 0 {
				return 0, io.EOF
			}
			return n, nil
		}
		if e == unix.EINTR {
			continue
		}
		if e != unix.EAGAIN && e != unix.EWOULDBLOCK {
			return 0, stage.Err
		}
		wait := 25 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			wait = time.Until(deadline)
		}
		if wait <= 0 {
			continue
		}
		fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
		_, e = unix.Poll(fds, int((wait+time.Millisecond-1)/time.Millisecond))
		if e != nil && e != unix.EINTR || fds[0].Revents&unix.POLLNVAL != 0 {
			return 0, stage.Err
		}
		// POLLIN|POLLHUP must drain through read(2), including buffered bytes,
		// until a real zero-length read. HUP itself is not an EOF shortcut.
	}
}

func (p *nativeAgentAuthPipe) Close() error {
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	if p.fd < 0 {
		return nil
	}
	if p.restore {
		if _, e := unix.FcntlInt(uintptr(p.fd), unix.F_SETFL, p.flags); e != nil {
			p.closeErr = stage.Err
		}
	}
	if unix.Close(p.fd) != nil {
		p.closeErr = stage.Err
	}
	return p.closeErr
}
