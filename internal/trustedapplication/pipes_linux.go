//go:build linux

package trustedapplication

import (
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

type applicationOwnedPipe struct {
	file *os.File
	once sync.Once
	err  error
}

func (p *applicationOwnedPipe) Read(b []byte) (int, error)  { return p.file.Read(b) }
func (p *applicationOwnedPipe) Write(b []byte) (int, error) { return p.file.Write(b) }
func (p *applicationOwnedPipe) Close() error {
	p.once.Do(func() { p.err = p.file.Close() })
	return p.err
}

// Opening this deliberate fixed kernel magic link creates an INDEPENDENT OFD.
// Changing a dup's flags would instead change the inherited SSH pipe's OFD.
// Serve performs the native-root fence before calling this helper. It closes
// only these pollable leases; the fixed worker process owns inherited stdio
// until exit, which the client separately joins through SSHWait/real EOF.
func ownApplicationPipe(value any, access int) (*applicationOwnedPipe, error) {
	original, ok := value.(*os.File)
	if !ok || original == nil || access != unix.O_RDONLY && access != unix.O_WRONLY {
		return nil, Err
	}
	raw, e := original.SyscallConn()
	if e != nil {
		return nil, Err
	}
	fd := -1
	var operation error
	e = raw.Control(func(number uintptr) {
		var before, after, actual unix.Stat_t
		flags, fe := unix.FcntlInt(number, unix.F_GETFL, 0)
		if fe != nil || flags&unix.O_ACCMODE != access || unix.Fstat(int(number), &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFIFO {
			operation = Err
			return
		}
		fd, operation = unix.Open("/proc/self/fd/"+strconv.Itoa(int(number)), access|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if operation != nil {
			return
		}
		afterFlags, ae := unix.FcntlInt(number, unix.F_GETFL, 0)
		ownedFlags, oe := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		closedFlags, ce := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if ae != nil || oe != nil || ce != nil || afterFlags != flags || ownedFlags&unix.O_ACCMODE != access || ownedFlags&unix.O_NONBLOCK == 0 || closedFlags&unix.FD_CLOEXEC == 0 || unix.Fstat(int(number), &after) != nil || unix.Fstat(fd, &actual) != nil || !samePipeIdentity(before, after) || !samePipeIdentity(before, actual) {
			operation = Err
		}
	})
	if e != nil || operation != nil || fd < 3 {
		if fd >= 0 {
			unix.Close(fd)
		}
		return nil, Err
	}
	file := os.NewFile(uintptr(fd), "anv-application-framing-lease")
	if file == nil {
		unix.Close(fd)
		return nil, Err
	}
	// A zero deadline creates no timer. It verifies successful runtime poller
	// registration instead of assuming that nonblocking flags imply pollability.
	if file.SetDeadline(time.Time{}) != nil {
		file.Close()
		return nil, Err
	}
	return &applicationOwnedPipe{file: file}, nil
}
func samePipeIdentity(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink
}
func applicationWorkerPipes(in io.Reader, out io.Writer) (io.ReadCloser, io.WriteCloser, error) {
	r, e := ownApplicationPipe(in, unix.O_RDONLY)
	if e != nil {
		return nil, nil, Err
	}
	w, e := ownApplicationPipe(out, unix.O_WRONLY)
	if e != nil {
		r.Close()
		return nil, nil, Err
	}
	var a, b unix.Stat_t
	if unix.Fstat(int(r.file.Fd()), &a) != nil || unix.Fstat(int(w.file.Fd()), &b) != nil || a.Dev == b.Dev && a.Ino == b.Ino {
		r.Close()
		w.Close()
		return nil, nil, Err
	}
	return r, w, nil
}
