//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"golang.org/x/sys/unix"
)

var errRefused = errors.New("image application bootstrap refused")

type nativeState struct {
	application *os.File
	identity    unix.Stat_t
}

func newNativeState() (*nativeState, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" || os.Getpid() != 1 || os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return nil, errRefused
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, errRefused
	}
	for _, group := range groups {
		if group != 65534 {
			return nil, errRefused
		}
	}
	if cwd, err := os.Getwd(); err != nil || cwd != "/" {
		return nil, errRefused
	}
	for fd := 0; fd < 3; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			return nil, errRefused
		}
		if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != unix.ENOTTY {
			return nil, errRefused
		}
	}
	if flag, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || flag != 1 {
		return nil, errRefused
	}
	var header unix.CapUserHeader
	header.Version = unix.LINUX_CAPABILITY_VERSION_3
	var capabilities [2]unix.CapUserData
	if unix.Capget(&header, &capabilities[0]) != nil {
		return nil, errRefused
	}
	for _, capability := range capabilities {
		if capability.Effective != 0 || capability.Permitted != 0 || capability.Inheritable != 0 {
			return nil, errRefused
		}
	}
	// Approved child values are intentionally readable by that child. The init's
	// control-pipe FDs and heap are not an alternative app output/getter channel.
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil || cloexecUnrelated() != nil {
		return nil, errRefused
	}
	fd, err := unix.Open(applicationapproval.ApplicationPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errRefused
	}
	file := os.NewFile(uintptr(fd), applicationapproval.ApplicationPath)
	var info unix.Stat_t
	err = unix.Fstat(fd, &info)
	state := &nativeState{application: file, identity: info}
	if err != nil || !state.current() {
		_ = file.Close()
		return nil, errRefused
	}
	return state, nil
}

func cloexecUnrelated() error {
	// Do not close Go runtime poller/signal descriptors. Kernel CLOEXEC removes
	// every unrelated inherited descriptor at the application exec boundary.
	return unix.CloseRange(3, uint(^uint32(0)), unix.CLOSE_RANGE_CLOEXEC)
}

func (s *nativeState) current() bool {
	if s == nil || s.application == nil {
		return false
	}
	var held, named unix.Stat_t
	if unix.Fstat(int(s.application.Fd()), &held) != nil || unix.Lstat(applicationapproval.ApplicationPath, &named) != nil || held.Mode != unix.S_IFREG|0o555 || held.Size <= 0 || held.Size > 128<<20 || held.Uid != 0 || held.Gid != 0 || held.Nlink != 1 || !sameApplicationStamp(held, named) || !sameApplicationStamp(s.identity, held) {
		return false
	}
	return true
}

func sameApplicationStamp(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func (s *nativeState) admit(request applicationapproval.BootstrapRequest) error {
	var stack unix.Rlimit
	if !s.current() || !request.Valid(time.Now()) || unix.Getrlimit(unix.RLIMIT_STACK, &stack) != nil || !argumentCapacity(stack.Cur, os.Getpagesize()) {
		return errRefused
	}
	return nil
}

func argumentCapacity(stack uint64, page int) bool {
	// Worst case is <1.1MiB strings/pointers, <128KiB per value+name.
	// Linux's >=8MiB stack yields >=2MiB exec capacity; >=4KiB pages
	// accommodate every approved individual argv/environment string.
	return stack >= 8<<20 && page >= 4096
}

func (s *nativeState) execute(ctx context.Context, argv, environment []string) error {
	if ctx.Err() != nil || !s.current() || !applicationapproval.ArgvValid(argv) || cloexecUnrelated() != nil {
		return errRefused
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return errRefused
	}
	command := exec.CommandContext(ctx, applicationapproval.ApplicationPath, argv[1:]...)
	command.Args = append([]string(nil), argv...)
	command.Env = environment
	command.Dir = "/"
	command.Stdin, command.Stdout, command.Stderr = null, null, null
	command.ExtraFiles = nil
	started := command.Start()
	closed := null.Close()
	if started != nil {
		return errRefused
	}
	waited := command.Wait()
	if closed != nil || waited != nil || ctx.Err() != nil || !s.current() {
		return errRefused
	}
	return nil
}

func (s *nativeState) close() error {
	if s == nil || s.application == nil {
		return nil
	}
	err := s.application.Close()
	s.application = nil
	return err
}
