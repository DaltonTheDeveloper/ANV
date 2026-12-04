//go:build linux

package remotework

import (
	"context"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

func privatePTYDescriptors() (*os.File, *os.File, *os.File, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || guard.CheckOnlineOwnerPlatform() != nil {
		return nil, nil, nil, Err
	}
	for _, fd := range []int{3, 4, 5} {
		unix.CloseOnExec(fd)
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if e != nil || flags&unix.FD_CLOEXEC == 0 {
			return nil, nil, nil, Err
		}
	}
	var info [2]unix.Stat_t
	for i, fd := range []int{3, 4} {
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		access := unix.O_RDONLY
		if i == 1 {
			access = unix.O_WRONLY
		}
		if e != nil || flags&unix.O_ACCMODE != access || unix.Fstat(fd, &info[i]) != nil || info[i].Mode&unix.S_IFMT != unix.S_IFIFO {
			return nil, nil, nil, Err
		}
	}
	if info[0].Dev == info[1].Dev && info[0].Ino == info[1].Ino {
		return nil, nil, nil, Err
	}
	sid, e := unix.Getsid(0)
	if e != nil || sid != os.Getpid() {
		return nil, nil, nil, Err
	}
	for _, fd := range []int{0, 1} {
		ts, e := unix.IoctlGetInt(fd, unix.TIOCGSID)
		pg, pe := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		if e != nil || pe != nil || ts != sid || pg != unix.Getpgrp() {
			return nil, nil, nil, Err
		}
	}
	return os.NewFile(3, "anv-private-pty-init"), os.NewFile(4, "anv-private-pty-result"), os.NewFile(5, "anv-private-parent-pidfd"), nil
}
func agentPTYParentCurrent(fd int, pid int) bool {
	if pid <= 1 || pid != os.Getppid() || unix.PidfdSendSignal(fd, 0, nil, 0) != nil {
		return false
	}
	f, e := os.Open("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if e != nil {
		return false
	}
	raw, re := io.ReadAll(io.LimitReader(f, 4097))
	ce := f.Close()
	if re != nil || ce != nil || len(raw) > 4096 {
		return false
	}
	matches := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Pid:\t") {
			value, e := strconv.Atoi(strings.TrimPrefix(line, "Pid:\t"))
			if e != nil || value != pid {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

// ServeAgentPTYChild is the fixed root-only private runner. It consumes only
// owned anonymous pipes and a fresh controlling slave; it is not SSH or an
// alternate credential/public command parser. No borrowed owner FD is closed.
func ServeAgentPTYChild(parent context.Context) (err error) {
	if parent == nil || parent.Err() != nil {
		return Err
	}
	init, result, parentFD, e := privatePTYDescriptors()
	if e != nil {
		return Err
	}
	defer func() {
		for _, f := range []*os.File{init, result, parentFD} {
			if f != nil && f.Close() != nil {
				err = Err
			}
		}
	}()
	var value agentPTYChildInit
	if frameRead(init, requestLimit+agentHeaderLimit, &value) != nil || value.Kind != agentPTYChildKind || !validPTYRequest(value.Request) || value.Request.Nonce != value.Hello.Header.Nonce || value.Request.PolicySHA256 != value.Hello.Header.PolicySHA256 || ptyRequestDigest(value.Request) != value.Hello.Header.RequestSHA256 || value.Request.Rows != value.Hello.Rows || value.Request.Columns != value.Hello.Columns || !agentPTYParentCurrent(int(parentFD.Fd()), value.ParentPID) {
		return Err
	}
	deadline := time.Unix(0, value.Deadline)
	if !deadline.After(time.Now()) || deadline.After(time.Now().Add(sessionLimit)) {
		return Err
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	secret, e := readAgentAuth(init, value.Hello.Header)
	if e != nil {
		return Err
	}
	defer clear(secret.Token)
	if realEOF(init) != nil || init.Close() != nil {
		return Err
	}
	init = nil
	running, e := openRunningWorker()
	if e != nil {
		return Err
	}
	defer func() {
		if running.file.Close() != nil {
			err = Err
		}
	}()
	c, p, current, e := ptyWorkerConfiguration(ctx, "/etc/anv/remote-worker.json", value.Hello, running.identity)
	if e != nil {
		return Err
	}
	if !current() || !agentPTYParentCurrent(int(parentFD.Fd()), value.ParentPID) || agentContains(value.Request.Files, value.Request.Argv, secret.Token) {
		return Err
	}

	watcherDone := make(chan struct{})
	go func() { defer close(watcherDone); watchAgentPTYLifetime(ctx, int(parentFD.Fd()), cancel) }()
	defer func() { cancel(); <-watcherDone }()
	var diagnostics cappedOutput
	defer func() { clear(diagnostics.Bytes()) }()
	r, e := guard.WorkOnlineChangesPTYWithState(ctx, filepathState(c.StateParent, value.Request.Nonce), c.Image, value.Request.Files, value.Request.Candidates, value.Request.Argv, p, guard.LimitedProviderAuth{Purpose: secret.Purpose, Provider: secret.Provider, Token: secret.Token}, os.Stdin, os.Stdout, &diagnostics)
	if e != nil || ctx.Err() != nil || !current() || !agentPTYParentCurrent(int(parentFD.Fd()), value.ParentPID) || r.GuestExitStatus != nil {
		return Err
	}
	final := agentPTYResult{Nonce: value.Request.Nonce, RequestSHA256: value.Hello.Header.RequestSHA256, Files: r.Files}
	if !validPTYResult(final, value.Hello.Header, value.Request.Candidates) || agentContains(final.Files, nil, secret.Token) || frameWrite(result, resultLimit, agentPTYChildResult{agentPTYChildKind, final, true}) != nil || ctx.Err() != nil || !current() {
		return Err
	}
	return nil
}
func filepathState(parent, nonce string) string {
	return parent + string(os.PathSeparator) + "remote-" + nonce
}

// Parent death cancels the guard context so its unchanged quarantine/cleanup
// can run; holding a pidfd alone is not a lifetime barrier or cleanup proof.
func watchAgentPTYLifetime(ctx context.Context, fd int, cancel context.CancelFunc) {
	for {
		if ctx.Err() != nil {
			return
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(p, 50)
		if e == unix.EINTR {
			continue
		}
		if e != nil || n > 0 {
			cancel()
			return
		}
	}
}
